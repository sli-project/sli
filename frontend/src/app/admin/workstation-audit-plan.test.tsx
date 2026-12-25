// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, ApiResponseError, type AgentItem, type AgentWindowsAudit } from "../../api/client";
import type { AppControlPlan, DefenderPlan, FirewallAuditPlan, WorkstationAuditPlan, WorkstationSigmaPlan, WorkstationSysmonPlan } from "../../api/agent-audit-types";
import { localeRuntime, setLocale, t } from "../../i18n";
import { WORKSTATION_AUDIT_ROWS, WorkstationAuditPlanControls } from "./workstation-audit-plan";

const ALL_10_SERVER_GROUPS = [
  "logons", "session_connections",
  "local_admins", "local_accounts",
  "service_installation", "scheduled_tasks",
  "processes",
  "usb", "device_installation",
  "code_integrity",
] as const;

const baseAgent: AgentItem = {
  id: "00000000-0000-4000-8000-000000000001",
  host_id: "00000000-0000-4000-8000-000000000002",
  status: "active",
  last_seen: "2026-12-20T10:00:00Z",
  policy_revision: 7,
  applied_policy_revision: 7,
  machine_role: "workstation",
  rights_probe: { workstation_audit_client_v1: true, windows_audit_group_off_v1: true },
  certificates: [],
  assigned_modules: [{ module_id: "sli.workstations", enabled: true, config: {} }],
};

const basePlan: WorkstationAuditPlan = {
  plan_sha256: "f".repeat(64),
  can_apply: false,
  blocking_reason: null,
  unavailable_groups: [],
  defender_event_ids: [5001, 5004, 5007, 5010, 5012],
  supports_group_removal: true,
  groups: [
    {
      group: "logons", event_ids: [4624, 4625], unavailable: null, checks: [
        { name: "logon", success: true, failure: true, actual_success: true, actual_failure: true, state: "ok", policy_name: null },
      ],
    },
    {
      group: "session_connections", event_ids: [4778, 4779], unavailable: null, checks: [
        { name: "other_logon", success: true, failure: false, actual_success: true, actual_failure: false, state: "ok", policy_name: null },
      ],
    },
    {
      group: "local_admins", event_ids: [4732, 4733], unavailable: null, checks: [
        { name: "security_group_management", success: true, failure: false, actual_success: false, actual_failure: false, state: "missing", policy_name: null },
      ],
    },
    {
      group: "local_accounts", event_ids: [4720, 4722, 4725, 4726, 4781], unavailable: null, checks: [
        { name: "user_account_management", success: true, failure: false, actual_success: false, actual_failure: false, state: "missing", policy_name: null },
      ],
    },
  ],
  active_groups: ["logons", "session_connections"],
  command_line: false,
  resulting_groups: ["logons", "session_connections"],
  resulting_command_line: false,
  command_line_enabled: false,
  powershell: { channel_enabled: true, script_block_logging_enabled: false },
  powershell_unavailable: "not_admitted",
  observed_at: "2026-12-20T09:59:00Z",
};

const savedRevision = { status: "saved" as const, policy_revision: 8 };

function makeFirewallPlan(overrides: Partial<FirewallAuditPlan> = {}): FirewallAuditPlan {
  return {
    agent_id: baseAgent.id,
    expected_revision: baseAgent.policy_revision,
    plan_sha256: "e".repeat(64),
    can_apply: false,
    blocking_reason: "hidden",
    workstation: true,
    current_groups: [],
    active_settings: [],
    checks: [],
    observed_at: null,
    settings_restored: true,
    safe_to_downgrade: true,
    older_collection_suspended: false,
    older_collection_suspended_after: false,
    added_event_ids: [],
    removed_event_ids: [],
    restore_required: false,
    can_restore: false,
    event_ids_after: [],
    settings_after: [],
    ...overrides,
  };
}

function renderControls(
  props: Partial<Parameters<typeof WorkstationAuditPlanControls>[0]> = {},
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } }),
) {
  const onSaved = props.onSaved ?? vi.fn().mockResolvedValue(undefined);
  const view = render(
    <QueryClientProvider client={client}>
      <WorkstationAuditPlanControls agent={props.agent ?? baseAgent} timeZone="UTC" onSaved={onSaved} canManage={props.canManage} busy={props.busy}/>
    </QueryClientProvider>,
  );
  return {
    ...view,
    client,
    onSaved,
    rerenderControls: (next: Partial<Parameters<typeof WorkstationAuditPlanControls>[0]>) => view.rerender(
      <QueryClientProvider client={client}>
        <WorkstationAuditPlanControls
          agent={next.agent ?? props.agent ?? baseAgent}
          timeZone="UTC"
          onSaved={next.onSaved ?? onSaved}
          canManage={next.canManage ?? props.canManage}
          busy={next.busy ?? props.busy}
        />
      </QueryClientProvider>,
    ),
  };
}

beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("ru");
  vi.spyOn(api, "previewDefender").mockResolvedValue({ state: "hidden" });
  vi.spyOn(api, "previewAppControl").mockResolvedValue({ state: "hidden" });
  vi.spyOn(api, "previewWorkstationSysmon").mockResolvedValue({ state: "hidden" });
  vi.spyOn(api, "previewWorkstationSigma").mockResolvedValue({ state: "hidden" });
  vi.spyOn(api, "previewFirewallAuditPlan").mockImplementation(async ({ agent_id, expected_revision }) =>
    makeFirewallPlan({ agent_id, expected_revision }));
});

afterEach(() => {
  cleanup();
  setLocale("ru");
  vi.restoreAllMocks();
});

describe("WorkstationAuditPlanControls", () => {
  it.each(["ru", "en"] as const)(
    "renders one table with switches, no checkboxes, no Why, preview block, PowerShell or Defender channel-only text (%s)",
    async locale => {
      setLocale(locale);
      vi.spyOn(api, "previewWorkstationAuditPlan").mockResolvedValue(basePlan);
      renderControls();

      await screen.findByText(t("agents.auditTable.ws.logons_sessions.title"));
      expect(screen.getAllByRole("table")).toHaveLength(1);
      expect(screen.queryAllByRole("checkbox")).toHaveLength(0);
      expect(screen.getAllByRole("switch")).toHaveLength(2);
      expect(screen.queryByText(t("agents.auditWhy.column"))).toBeNull();
      expect(screen.queryByRole("button", { name: t("agents.auditPlan.preview") })).toBeNull();
      expect(screen.queryByText(/Microsoft-Windows-PowerShell\/Operational/)).toBeNull();
      expect(screen.queryByText(t("agents.auditPlan.powershell"))).toBeNull();
      expect(screen.queryByText(/Defender\/Operational.*5004/)).toBeNull();
      expect(screen.getByText(t("agents.auditTable.enabledSummary", { enabled: 1, total: 2 }))).toBeTruthy();
      expect(screen.getByRole("button", { name: t("agents.auditTable.enableAll") })).toBeTruthy();
      expect(screen.getByText(/Проверено|Checked/)).toBeTruthy();
    },
  );

  it("shows exact partial, enabled and unknown statuses and hides Enable all when complete", async () => {
    const partialPlan: WorkstationAuditPlan = {
      ...basePlan,
      groups: [
        {
          group: "local_admins", event_ids: [4732, 4733], unavailable: null, checks: [
            { name: "security_group_management", success: true, failure: false, actual_success: true, actual_failure: false, state: "ok", policy_name: null },
          ],
        },
        {
          group: "local_accounts", event_ids: [4720, 4722, 4725, 4726, 4781], unavailable: null, checks: [
            { name: "user_account_management", success: true, failure: false, actual_success: false, actual_failure: false, state: "missing", policy_name: null },
          ],
        },
      ],
    };
    const preview = vi.spyOn(api, "previewWorkstationAuditPlan")
      .mockResolvedValueOnce(partialPlan)
      .mockResolvedValueOnce({
        ...partialPlan,
        groups: partialPlan.groups.map(group => ({
          ...group,
          checks: group.checks.map(check => ({ ...check, actual_success: true, state: "ok" as const })),
        })),
      })
      .mockResolvedValueOnce({
        ...partialPlan,
        blocking_reason: "agent_check_pending",
        observed_at: null,
        groups: partialPlan.groups.map(group => ({
          ...group,
          checks: group.checks.map(check => ({ ...check, actual_success: null, actual_failure: null, state: "unknown" as const })),
        })),
      });

    const view = renderControls();
    expect(await screen.findByText(t("agents.auditTable.disabledPartial", { disabled: 1, total: 2 }))).toBeTruthy();
    expect(screen.getByRole("button", { name: t("agents.auditTable.enableAll") })).toBeTruthy();

    view.rerenderControls({ agent: { ...baseAgent, policy_revision: 8, applied_policy_revision: 8 } });
    expect(await screen.findByText(t("agents.auditTable.enabled"))).toBeTruthy();
    expect(screen.queryByRole("button", { name: t("agents.auditTable.enableAll") })).toBeNull();

    cleanup();
    renderControls({ agent: { ...baseAgent, policy_revision: 9, applied_policy_revision: 8, windows_audit: undefined } });
    const row = (await screen.findByText(t("agents.auditTable.ws.local_accounts.title"))).closest("tr")!;
    expect(within(row).getByText("—")).toBeTruthy();
    expect(screen.queryByText(/Включено 0 из/)).toBeNull();
    expect(preview).toHaveBeenCalledTimes(3);
  });

  it("keeps last report values and time when report is stale, disables switches and Enable all, adds no freshness text, and hides summary without a report", async () => {
    const stalePlan: WorkstationAuditPlan = {
      ...basePlan,
      blocking_reason: "agent_check_pending",
      observed_at: null,
      supports_group_removal: false,
      groups: basePlan.groups.map(group => ({
        ...group,
        checks: group.checks.map(check => ({ ...check, actual_success: null, actual_failure: null, state: "unknown" as const })),
      })),
    };
    const previousReport: AgentWindowsAudit = {
      policy_revision: 7,
      reported_at: "2026-12-20T10:00:00Z",
      checked_at: "2026-12-20T09:59:00Z",
      management_state: "applied",
      command_line_enabled: false,
      families: {
        logons: {
          state: "ok",
          non_security_channels: [],
          required: [
            { guid: "g1", subcategory: "logon", success: true, failure: true, actual_success: true, actual_failure: true, state: "ok", enabled_at: "2026-12-20T09:59:00Z" },
            { guid: "g2", subcategory: "other_logon", success: true, failure: false, actual_success: true, actual_failure: false, state: "ok", enabled_at: "2026-12-20T09:59:00Z" },
          ],
        },
        local_admins: {
          state: "missing",
          non_security_channels: [],
          required: [
            { guid: "g3", subcategory: "security_group_management", success: true, failure: false, actual_success: false, actual_failure: false, state: "missing" },
            { guid: "g4", subcategory: "user_account_management", success: true, failure: false, actual_success: false, actual_failure: false, state: "missing" },
          ],
        },
      },
    };
    vi.spyOn(api, "previewWorkstationAuditPlan").mockResolvedValue(stalePlan);

    renderControls({
      agent: { ...baseAgent, policy_revision: 8, applied_policy_revision: 7, windows_audit: previousReport },
    });

    expect(await screen.findByText(t("agents.auditTable.enabledSummary", { enabled: 1, total: 2 }))).toBeTruthy();
    expect(screen.getByText(t("agents.auditTable.enabled"))).toBeTruthy();
    expect(screen.getByText(t("agents.auditTable.disabled"))).toBeTruthy();
    expect(screen.getByText(/Проверено /)).toBeTruthy();
    expect(screen.queryByText(t("agents.auditPlan.checkPending"))).toBeNull();
    expect(screen.queryByText(t("agents.auditWhy.staleRows"))).toBeNull();
    expect(screen.getByRole("switch", { name: t("agents.auditTable.ws.logons_sessions.title") })).toHaveProperty("disabled", true);
    expect(screen.getByRole("switch", { name: t("agents.auditTable.ws.local_accounts.title") })).toHaveProperty("disabled", true);
    expect(screen.getByRole("button", { name: t("agents.auditTable.enableAll") })).toHaveProperty("disabled", true);
    expect(screen.getByRole("button", { name: t("agents.auditRestore") })).toHaveProperty("disabled", true);

    fireEvent.click(screen.getByText(t("agents.auditTable.ws.logons_sessions.title")).closest("tr")!);
    const details = screen.getByRole("group", { name: t("agents.auditTable.ws.logons_sessions.title") });
    expect(within(details).getAllByText("SLI").length).toBeGreaterThanOrEqual(1);

    cleanup();
    renderControls({ agent: { ...baseAgent, policy_revision: 8, applied_policy_revision: 7, windows_audit: undefined } });
    await screen.findByText(t("agents.auditTable.ws.logons_sessions.title"));
    expect(screen.queryByText(/Включено \d+ из \d+/)).toBeNull();
    expect(screen.queryByText(/Проверено /)).toBeNull();
    expect(screen.getAllByText("—").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByRole("switch", { name: t("agents.auditTable.ws.logons_sessions.title") })).toHaveProperty("disabled", true);
    expect(screen.getByRole("button", { name: t("agents.auditTable.enableAll") })).toHaveProperty("disabled", true);
  });

  it("disables policy-controlled rows, shows policy name or fallback, explains excluded group, and skips GPO/unavailable/command line in Enable all", async () => {
    const plan: WorkstationAuditPlan = {
      ...basePlan,
      active_groups: [],
      groups: [
        {
          group: "processes", event_ids: [4688], unavailable: null, checks: [
            { name: "process_creation", success: true, failure: false, actual_success: false, actual_failure: false, state: "managed_by_gpo", policy_name: "Synthetic policy" },
          ],
        },
        {
          group: "code_integrity", event_ids: [5038], unavailable: null, checks: [
            { name: "system_integrity", success: false, failure: true, actual_success: false, actual_failure: false, state: "managed_by_gpo", policy_name: null },
          ],
        },
        {
          group: "local_accounts", event_ids: [4720, 4722, 4725, 4726, 4781], unavailable: null, checks: [
            { name: "user_account_management", success: true, failure: false, actual_success: false, actual_failure: false, state: "missing", policy_name: null },
          ],
        },
        {
          group: "usb", event_ids: [6416], unavailable: "excluded_by_profile", checks: [],
        },
      ],
    };
    const preview = vi.spyOn(api, "previewWorkstationAuditPlan")
      .mockResolvedValueOnce(plan)
      .mockResolvedValueOnce({ ...plan, can_apply: true, resulting_groups: ["local_accounts"] });
    const apply = vi.spyOn(api, "applyWorkstationAuditPlan").mockResolvedValue(savedRevision);

    renderControls();
    await screen.findByText(t("agents.auditTable.ws.processes.title"));

    expect(screen.getByRole("switch", { name: t("agents.auditTable.ws.processes.title") })).toHaveProperty("disabled", true);
    expect(screen.getByText(/Synthetic policy/)).toBeTruthy();
    expect(screen.getByRole("switch", { name: t("agents.auditTable.ws.code_integrity.title") })).toHaveProperty("disabled", true);
    expect(screen.getByText(new RegExp(t("agents.auditTable.managedByGpo")))).toBeTruthy();
    expect(screen.getByRole("switch", { name: t("agents.auditTable.ws.usb_devices.title") })).toHaveProperty("disabled", true);

    fireEvent.click(screen.getByText(t("agents.auditTable.ws.usb_devices.title")).closest("tr")!);
    expect(screen.getByText(t("agents.workstationAudit.excludedByProfile"))).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: t("agents.auditTable.enableAll") }));
    await waitFor(() => expect(preview).toHaveBeenCalledTimes(2));
    expect(preview).toHaveBeenLastCalledWith({
      agent_id: baseAgent.id,
      expected_revision: 7,
      groups: ["local_accounts"],
      command_line: null,
      restore: false,
    });
    await waitFor(() => expect(apply).toHaveBeenCalledWith({
      agent_id: baseAgent.id,
      expected_revision: 7,
      groups: ["local_accounts"],
      command_line: null,
      restore: false,
      plan_sha256: plan.plan_sha256,
    }));
  });

  it("places Process command line inside expanded Process launches row with warning and confirmation and sends processes with command_line true", async () => {
    const plan: WorkstationAuditPlan = {
      ...basePlan,
      active_groups: [],
      groups: [
        {
          group: "processes", event_ids: [4688], unavailable: null, checks: [
            { name: "process_creation", success: true, failure: false, actual_success: false, actual_failure: false, state: "missing", policy_name: null },
          ],
        },
      ],
    };
    const preview = vi.spyOn(api, "previewWorkstationAuditPlan")
      .mockResolvedValueOnce(plan)
      .mockResolvedValueOnce({ ...plan, can_apply: true, resulting_groups: ["processes"], resulting_command_line: true });
    const apply = vi.spyOn(api, "applyWorkstationAuditPlan").mockResolvedValue(savedRevision);

    renderControls();
    await screen.findByText(t("agents.auditTable.ws.processes.title"));

    expect(screen.queryByRole("switch", { name: t("agents.auditTable.optional.commandLine.title") })).toBeNull();
    fireEvent.click(screen.getByText(t("agents.auditTable.ws.processes.title")).closest("tr")!);
    expect(screen.getByText(t("agents.auditTable.optional.commandLine.warning"))).toBeTruthy();

    fireEvent.click(screen.getByRole("switch", { name: t("agents.auditTable.optional.commandLine.title") }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(t("agents.auditTable.optional.commandLine.warning"))).toBeTruthy();
    expect(preview).toHaveBeenCalledTimes(1);
    expect(apply).not.toHaveBeenCalled();

    fireEvent.click(within(dialog).getByRole("button", { name: t("agents.auditApply") }));
    await waitFor(() => expect(preview).toHaveBeenLastCalledWith({
      agent_id: baseAgent.id,
      expected_revision: 7,
      groups: ["processes"],
      command_line: true,
      restore: false,
    }));
    await waitFor(() => expect(apply).toHaveBeenCalledWith({
      agent_id: baseAgent.id,
      expected_revision: 7,
      groups: ["processes"],
      command_line: true,
      restore: false,
      plan_sha256: plan.plan_sha256,
    }));
  });

  it("enables a row via preview then apply with plan_sha256 and waits for the agent report without flipping optimistically", async () => {
    const initial: WorkstationAuditPlan = {
      ...basePlan,
      active_groups: [],
      groups: [
        {
          group: "local_accounts", event_ids: [4720, 4722, 4725, 4726, 4781], unavailable: null, checks: [
            { name: "user_account_management", success: true, failure: false, actual_success: false, actual_failure: false, state: "missing", policy_name: null },
          ],
        },
      ],
    };
    const confirmed: WorkstationAuditPlan = {
      ...initial,
      active_groups: ["local_accounts"],
      groups: [
        {
          group: "local_accounts", event_ids: [4720, 4722, 4725, 4726, 4781], unavailable: null, checks: [
            { name: "user_account_management", success: true, failure: false, actual_success: true, actual_failure: false, state: "ok", policy_name: null },
          ],
        },
      ],
    };
    const preview = vi.spyOn(api, "previewWorkstationAuditPlan")
      .mockResolvedValueOnce(initial)
      .mockResolvedValueOnce({ ...initial, can_apply: true, resulting_groups: ["local_accounts"] })
      .mockResolvedValueOnce(confirmed);
    const apply = vi.spyOn(api, "applyWorkstationAuditPlan").mockResolvedValue(savedRevision);

    const view = renderControls();
    const sw = () => screen.getByRole("switch", { name: t("agents.auditTable.ws.local_accounts.title") });
    await waitFor(() => expect(sw()).toHaveProperty("checked", false));
    fireEvent.click(sw());

    await waitFor(() => expect(preview).toHaveBeenCalledWith({
      agent_id: baseAgent.id,
      expected_revision: 7,
      groups: ["local_accounts"],
      command_line: null,
      restore: false,
    }));
    await waitFor(() => expect(apply).toHaveBeenCalledWith({
      agent_id: baseAgent.id,
      expected_revision: 7,
      groups: ["local_accounts"],
      command_line: null,
      restore: false,
      plan_sha256: initial.plan_sha256,
    }));
    expect(view.onSaved).toHaveBeenCalledTimes(1);
    expect(screen.getByText(t("agents.auditTable.enabling"))).toBeTruthy();
    expect(sw()).toHaveProperty("checked", false);
    expect(sw()).toHaveProperty("disabled", true);

    view.rerenderControls({ agent: { ...baseAgent, policy_revision: 8, applied_policy_revision: 8 } });
    expect(await screen.findByText(t("agents.auditTable.enabled"))).toBeTruthy();
    expect(sw()).toHaveProperty("checked", true);
    expect(sw()).toHaveProperty("disabled", false);
  });

  it("sends only active groups in remove_groups for a multi-group row and disables switch when no group is active", async () => {
    const partialActivePlan: WorkstationAuditPlan = {
      ...basePlan,
      active_groups: ["logons"],
      groups: [
        {
          group: "logons", event_ids: [4624, 4625], unavailable: null, checks: [
            { name: "logon", success: true, failure: true, actual_success: true, actual_failure: true, state: "ok", policy_name: null },
          ],
        },
        {
          group: "session_connections", event_ids: [4778, 4779], unavailable: null, checks: [
            { name: "other_logon", success: true, failure: false, actual_success: true, actual_failure: false, state: "ok", policy_name: null },
          ],
        },
      ],
    };
    const preview = vi.spyOn(api, "previewWorkstationAuditPlan")
      .mockResolvedValueOnce(partialActivePlan)
      .mockResolvedValueOnce({ ...partialActivePlan, can_apply: true, resulting_groups: [] });
    const apply = vi.spyOn(api, "applyWorkstationAuditPlan").mockResolvedValue(savedRevision);

    renderControls();
    const sw = () => screen.getByRole("switch", { name: t("agents.auditTable.ws.logons_sessions.title") });
    await waitFor(() => expect(sw()).toHaveProperty("checked", true));
    expect(sw()).toHaveProperty("disabled", false);
    fireEvent.click(sw());

    await waitFor(() => expect(preview).toHaveBeenLastCalledWith({
      agent_id: baseAgent.id,
      expected_revision: 7,
      groups: [],
      command_line: null,
      restore: false,
      remove_groups: ["logons"],
    }));
    await waitFor(() => expect(apply).toHaveBeenCalledWith({
      agent_id: baseAgent.id,
      expected_revision: 7,
      groups: [],
      command_line: null,
      restore: false,
      remove_groups: ["logons"],
      plan_sha256: partialActivePlan.plan_sha256,
    }));
    expect(screen.getByText(t("agents.auditTable.disabling"))).toBeTruthy();
    expect(sw()).toHaveProperty("checked", true);
    expect(sw()).toHaveProperty("disabled", true);

    cleanup();
    vi.spyOn(api, "previewWorkstationAuditPlan").mockResolvedValue({ ...partialActivePlan, active_groups: [] });
    renderControls();
    await waitFor(() => expect(sw()).toHaveProperty("checked", true));
    expect(sw()).toHaveProperty("disabled", true);
  });

  it("disables switch-off on an enabled row when supports_group_removal is absent or false", async () => {
    const enabledOnlyPlan: WorkstationAuditPlan = {
      ...basePlan,
      groups: basePlan.groups.slice(0, 2),
      active_groups: ["logons", "session_connections"],
    };
    const sw = () => screen.getByRole("switch", { name: t("agents.auditTable.ws.logons_sessions.title") });

    vi.spyOn(api, "previewWorkstationAuditPlan").mockResolvedValueOnce({ ...enabledOnlyPlan, supports_group_removal: undefined });
    renderControls();
    await waitFor(() => expect(sw()).toHaveProperty("checked", true));
    expect(sw()).toHaveProperty("disabled", true);

    cleanup();
    vi.spyOn(api, "previewWorkstationAuditPlan").mockResolvedValueOnce({ ...enabledOnlyPlan, supports_group_removal: false });
    renderControls();
    await waitFor(() => expect(sw()).toHaveProperty("checked", true));
    expect(sw()).toHaveProperty("disabled", true);

    cleanup();
    vi.spyOn(api, "previewWorkstationAuditPlan").mockResolvedValueOnce({ ...enabledOnlyPlan, supports_group_removal: true });
    renderControls();
    await waitFor(() => expect(sw()).toHaveProperty("checked", true));
    expect(sw()).toHaveProperty("disabled", false);
  });

  it.each(["ru", "en"] as const)(
    "shows disableFailed with reason on refused switch-off and retries with the new revision on click (%s)",
    async locale => {
      setLocale(locale);
      const enabledPlan: WorkstationAuditPlan = {
        ...basePlan,
        groups: basePlan.groups.slice(0, 2),
        active_groups: ["logons", "session_connections"],
        supports_group_removal: true,
      };
      const preview = vi.spyOn(api, "previewWorkstationAuditPlan")
        .mockResolvedValueOnce(enabledPlan)
        .mockResolvedValueOnce({ ...enabledPlan, can_apply: false, supports_group_removal: false });
      const apply = vi.spyOn(api, "applyWorkstationAuditPlan").mockResolvedValue(savedRevision);

      renderControls();
      const sw = () => screen.getByRole("switch", { name: t("agents.auditTable.ws.logons_sessions.title") });
      await waitFor(() => expect(sw()).toHaveProperty("disabled", false));
      fireEvent.click(sw());

      await waitFor(() => expect(preview).toHaveBeenCalledTimes(2));
      expect(apply).not.toHaveBeenCalled();
      expect(await screen.findByText(t("agents.auditTable.disableFailed"))).toBeTruthy();
      expect(screen.queryByText(t("agents.auditTable.enableFailed"))).toBeNull();
      expect(screen.getByRole("alert").textContent).toContain(t("agents.auditPlan.upgrade"));
      await waitFor(() => expect(sw()).toHaveProperty("disabled", true));

      cleanup();
      const rev8Digest = "b".repeat(64);
      const previewRetry = vi.spyOn(api, "previewWorkstationAuditPlan")
        .mockResolvedValueOnce(enabledPlan)
        .mockResolvedValueOnce({ ...enabledPlan, can_apply: true })
        .mockResolvedValueOnce(enabledPlan)
        .mockResolvedValueOnce({ ...enabledPlan, can_apply: true, plan_sha256: rev8Digest });
      const applyRetry = vi.spyOn(api, "applyWorkstationAuditPlan")
        .mockRejectedValueOnce(new ApiResponseError(409, "agent_policy_revision_conflict"))
        .mockResolvedValueOnce({ status: "saved", policy_revision: 9 });

      const view = renderControls();
      await waitFor(() => expect(sw()).toHaveProperty("disabled", false));
      fireEvent.click(sw());

      expect(await screen.findByText(t("agents.auditTable.disableFailed"))).toBeTruthy();
      expect(screen.getByRole("alert").textContent).toContain(t("agents.auditPlan.stale"));
      expect(view.onSaved).toHaveBeenCalledTimes(1);

      view.rerenderControls({ agent: { ...baseAgent, policy_revision: 8, applied_policy_revision: 8 } });
      await waitFor(() => expect(previewRetry).toHaveBeenCalledWith(expect.objectContaining({ expected_revision: 8, groups: [] })));
      await waitFor(() => expect(screen.getAllByRole("button", { name: t("agents.auditTable.retry") })[0]).toHaveProperty("disabled", false));

      fireEvent.click(screen.getAllByRole("button", { name: t("agents.auditTable.retry") })[0]);
      await waitFor(() => expect(applyRetry).toHaveBeenCalledTimes(2));
      expect(previewRetry).toHaveBeenLastCalledWith({
        agent_id: baseAgent.id,
        expected_revision: 8,
        groups: [],
        command_line: null,
        restore: false,
        remove_groups: ["logons", "session_connections"],
      });
      expect(applyRetry).toHaveBeenLastCalledWith({
        agent_id: baseAgent.id,
        expected_revision: 8,
        groups: [],
        command_line: null,
        restore: false,
        remove_groups: ["logons", "session_connections"],
        plan_sha256: rev8Digest,
      });
    },
  );

  it("disables controls without manage rights, expands via click/Enter/Space, and never expands on switch click", async () => {
    vi.spyOn(api, "previewWorkstationAuditPlan").mockResolvedValue({ ...basePlan, can_apply: true });
    vi.spyOn(api, "applyWorkstationAuditPlan").mockResolvedValue(savedRevision);

    const view = renderControls({ canManage: false });
    await screen.findByText(t("agents.auditTable.ws.logons_sessions.title"));
    expect(screen.getByRole("switch", { name: t("agents.auditTable.ws.logons_sessions.title") })).toHaveProperty("disabled", true);
    expect(screen.getByRole("switch", { name: t("agents.auditTable.ws.local_accounts.title") })).toHaveProperty("disabled", true);
    expect(screen.getByRole("button", { name: t("agents.auditTable.enableAll") })).toHaveProperty("disabled", true);
    expect(screen.getByRole("button", { name: t("agents.auditRestore") })).toHaveProperty("disabled", true);

    view.rerenderControls({ canManage: true });
    const logonsRow = screen.getByText(t("agents.auditTable.ws.logons_sessions.title")).closest("tr")!;
    const accountsRow = screen.getByText(t("agents.auditTable.ws.local_accounts.title")).closest("tr")!;

    fireEvent.click(logonsRow);
    expect(screen.getByRole("group", { name: t("agents.auditTable.ws.logons_sessions.title") })).toBeTruthy();

    fireEvent.keyDown(accountsRow, { key: "Enter" });
    expect(screen.queryByRole("group", { name: t("agents.auditTable.ws.logons_sessions.title") })).toBeNull();
    expect(screen.getByRole("group", { name: t("agents.auditTable.ws.local_accounts.title") })).toBeTruthy();

    fireEvent.keyDown(accountsRow, { key: " " });
    expect(screen.queryByRole("group", { name: t("agents.auditTable.ws.local_accounts.title") })).toBeNull();

    fireEvent.click(screen.getByRole("switch", { name: t("agents.auditTable.ws.local_accounts.title") }));
    expect(screen.queryByRole("group", { name: t("agents.auditTable.ws.local_accounts.title") })).toBeNull();
  });

  it("shows Restore only when active_groups is non-empty and asks for confirmation before sending restore", async () => {
    const emptyActive: WorkstationAuditPlan = { ...basePlan, active_groups: [] };
    const firstPreview = vi.spyOn(api, "previewWorkstationAuditPlan").mockResolvedValueOnce(emptyActive);

    renderControls();
    await screen.findByText(t("agents.auditTable.ws.logons_sessions.title"));
    expect(screen.queryByRole("button", { name: t("agents.auditRestore") })).toBeNull();

    cleanup();
    firstPreview.mockRestore();
    const restoreDigest = "d".repeat(64);
    const preview = vi.spyOn(api, "previewWorkstationAuditPlan")
      .mockResolvedValueOnce(basePlan)
      .mockResolvedValueOnce({ ...basePlan, can_apply: true, resulting_groups: [], plan_sha256: restoreDigest });
    const apply = vi.spyOn(api, "applyWorkstationAuditPlan").mockResolvedValue(savedRevision);

    renderControls();
    const restoreButton = await screen.findByRole("button", { name: t("agents.auditRestore") });
    fireEvent.click(restoreButton);

    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(t("agents.auditPlan.restoreKeepsCollection"))).toBeTruthy();
    expect(preview).toHaveBeenCalledTimes(1);
    expect(apply).not.toHaveBeenCalled();

    fireEvent.click(within(dialog).getByRole("button", { name: t("agents.auditRestore") }));
    await waitFor(() => expect(preview).toHaveBeenLastCalledWith({
      agent_id: baseAgent.id,
      expected_revision: 7,
      groups: [],
      command_line: null,
      restore: true,
    }));
    await waitFor(() => expect(apply).toHaveBeenCalledWith({
      agent_id: baseAgent.id,
      expected_revision: 7,
      groups: [],
      command_line: null,
      restore: true,
      plan_sha256: restoreDigest,
    }));
  });

  it("maps every one of the 10 workstation server groups to exactly one row and hides rows without offered groups", async () => {
    const seen = new Map<string, string[]>();
    for (const row of WORKSTATION_AUDIT_ROWS) {
      for (const group of row.groups) {
        seen.set(group, [...(seen.get(group) ?? []), row.key]);
      }
    }
    for (const group of ALL_10_SERVER_GROUPS) {
      expect(seen.get(group), `group ${group}`).toHaveLength(1);
    }
    expect(seen.size).toBe(ALL_10_SERVER_GROUPS.length);

    vi.spyOn(api, "previewWorkstationAuditPlan").mockResolvedValue({
      ...basePlan,
      groups: [
        {
          group: "code_integrity", event_ids: [5038], unavailable: null, checks: [
            { name: "system_integrity", success: false, failure: true, actual_success: false, actual_failure: false, state: "missing", policy_name: null },
          ],
        },
      ],
      active_groups: [],
    });
    renderControls();
    expect(await screen.findByText(t("agents.auditTable.ws.code_integrity.title"))).toBeTruthy();
    expect(screen.getAllByRole("switch")).toHaveLength(1);
    expect(screen.queryByText(t("agents.auditTable.ws.logons_sessions.title"))).toBeNull();
  });

  it.each(["ru", "en"] as const)(
    "renders all six additional workstation rows in order in one table with zero details, no firewall heading, Sigma inside Processes, and excludes non-switch rows from summary and Enable all (%s)",
    async locale => {
      setLocale(locale);
      const planWithProcesses: WorkstationAuditPlan = {
        ...basePlan,
        groups: [
          ...basePlan.groups,
          {
            group: "processes", event_ids: [4688], unavailable: null, checks: [
              { name: "process_creation", success: true, failure: false, actual_success: false, actual_failure: false, state: "missing", policy_name: null },
            ],
          },
        ],
      };
      const observed = "2026-12-20T09:59:00Z";
      const wsPreview = vi.spyOn(api, "previewWorkstationAuditPlan")
        .mockResolvedValueOnce(planWithProcesses)
        .mockResolvedValueOnce({ ...planWithProcesses, can_apply: true, resulting_groups: ["logons", "session_connections", "local_admins", "local_accounts", "processes"] });
      const wsApply = vi.spyOn(api, "applyWorkstationAuditPlan").mockResolvedValue(savedRevision);
      vi.spyOn(api, "previewDefender").mockResolvedValue({
        state: "observed", enabled: true, fresh_seconds: 120,
        observation: {
          revision: 7, observed_at: observed, from_utc: observed, engine_version: "1.1.12345.4",
          snapshot: { state: "available", components: { antivirus_enabled: true } },
          journal: "read", counts: { "1116": 1 },
        },
      } satisfies DefenderPlan);
      vi.spyOn(api, "previewAppControl").mockImplementation(async ({ app_control }) => {
        if (app_control === "outlook_ntlm") {
          return {
            state: "observed", revision: 7, provider: "Microsoft-Windows-NTLM",
            channel: "Microsoft-Windows-NTLM/Operational", subscribed: true, fresh_seconds: 900,
            observation: {
              provider: "Microsoft-Windows-NTLM", channel: "Microsoft-Windows-NTLM/Operational",
              enabled: true, enhanced_logging: true, owner: "ok", management: "sli", status: "read",
              supported: [4020, 4021], observed_at: observed, from_utc: observed,
              events: [{ id: 4020, record: "11", at: observed, process_match: "classic_path" }],
            },
          } satisfies AppControlPlan;
        }
        if (app_control === "smb_client") {
          return {
            state: "observed", revision: 7, provider: "Microsoft-Windows-SMBClient",
            channel: "Microsoft-Windows-SMBClient/Security", subscribed: true, fresh_seconds: 900,
            observation: {
              provider: "Microsoft-Windows-SMBClient", channel: "Microsoft-Windows-SMBClient/Security",
              enabled: true, event_version: 0, owner: "ok", management: "sli", status: "read",
              supported: [31017], observed_at: observed, from_utc: observed,
              events: [{ id: 31017, record: "12", at: observed }],
            },
          } satisfies AppControlPlan;
        }
        return {
          state: "observed", revision: 7, channel: "Microsoft-Windows-CodeIntegrity/Operational",
          subscribed: false, can_probe: true, can_subscribe: true, fresh_seconds: 900,
          observation: {
            enabled: true, owner: "ok", management: "none", status: "available",
            supported: [3076, 3077, 3089], observed_at: observed, from_utc: observed, events: [],
          },
        } satisfies AppControlPlan;
      });
      vi.spyOn(api, "previewWorkstationSysmon").mockResolvedValue({
        state: "available", enabled: false, can_probe: true, can_subscribe: true, limit: 20,
      } satisfies WorkstationSysmonPlan);
      vi.spyOn(api, "previewWorkstationSigma").mockResolvedValue({
        state: "off", enabled: false, can_apply: true, plan_sha256: "s".repeat(64),
      } satisfies WorkstationSigmaPlan);
      vi.spyOn(api, "previewFirewallAuditPlan").mockResolvedValue(makeFirewallPlan({
        blocking_reason: null,
        observed_at: observed,
        current_groups: [{ name: "firewall_blocks", event_ids: [5157], selected_ids: [], selected: false }],
        checks: [{ name: "filtering_platform_connection", current_mask: 0, target_mask: 2, state: "missing", owned: false }],
      }));

      const { container } = renderControls();
      await screen.findByText(t("agents.auditTable.row.firewall.title"));

      expect(screen.getAllByRole("table")).toHaveLength(1);
      expect(container.querySelectorAll("details")).toHaveLength(0);
      expect(screen.queryByText(t("agents.firewallAudit.title"))).toBeNull();

      const titles = [...container.querySelectorAll("tbody tr td:first-child .sli-agent-audit-table__group > span:last-child")].map(span => span.textContent?.trim());
      expect(titles).toEqual([
        t("agents.auditTable.ws.logons_sessions.title"),
        t("agents.auditTable.ws.local_accounts.title"),
        t("agents.auditTable.ws.processes.title"),
        t("agents.auditTable.ws.defender.title"),
        t("agents.auditTable.ws.app_control.title"),
        t("agents.auditTable.ws.outlook_ntlm.title"),
        t("agents.auditTable.ws.smb_client.title"),
        t("agents.auditTable.ws.sysmon.title"),
        t("agents.auditTable.row.firewall.title"),
      ]);

      // Only Defender among the 6 new rows has a switch.
      expect(within(screen.getByText(t("agents.auditTable.ws.defender.title")).closest("tr")!).getByRole("switch")).toBeTruthy();
      for (const titleKey of [
        "agents.auditTable.ws.app_control.title",
        "agents.auditTable.ws.outlook_ntlm.title",
        "agents.auditTable.ws.smb_client.title",
        "agents.auditTable.ws.sysmon.title",
        "agents.auditTable.row.firewall.title",
      ] as const) {
        expect(within(screen.getByText(t(titleKey)).closest("tr")!).queryByRole("switch")).toBeNull();
      }

      // Summary counts only rows with switches: logons_sessions (on), local_accounts (off), processes (off), defender (on) -> 2 of 4.
      expect(screen.getByText(t("agents.auditTable.enabledSummary", { enabled: 2, total: 4 }))).toBeTruthy();

      // Enable all sends only standard workstation groups, never Defender/AppControl/Sysmon/Firewall/Sigma.
      fireEvent.click(screen.getByRole("button", { name: t("agents.auditTable.enableAll") }));
      await waitFor(() => expect(wsApply).toHaveBeenCalledWith({
        agent_id: baseAgent.id,
        expected_revision: 7,
        groups: ["local_admins", "local_accounts", "processes"],
        command_line: null,
        restore: false,
        plan_sha256: planWithProcesses.plan_sha256,
      }));
      expect(wsPreview).toHaveBeenCalledTimes(2);

      // Sigma is inside expanded Processes row under Command line, with a Switch and no <details>.
      expect(screen.queryByText(t("agents.auditTable.optional.sigma.title"))).toBeNull();
      fireEvent.click(screen.getByText(t("agents.auditTable.ws.processes.title")).closest("tr")!);
      const detailsContainer = screen.getByRole("group", { name: t("agents.auditTable.ws.processes.title") }).parentElement!;
      const cmdLabel = within(detailsContainer).getByText(t("agents.auditTable.optional.commandLine.title"));
      const sigmaLabel = await within(detailsContainer).findByText(t("agents.auditTable.optional.sigma.title"));
      expect(cmdLabel.compareDocumentPosition(sigmaLabel) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      expect(within(detailsContainer).getByRole("switch", { name: t("agents.auditTable.optional.sigma.title") })).toBeTruthy();
      expect(container.querySelectorAll("details")).toHaveLength(0);

      // Expanding Outlook NTLM and SMB client with event samples still creates zero <details>.
      fireEvent.click(screen.getByText(t("agents.auditTable.ws.outlook_ntlm.title")).closest("tr")!);
      expect(await screen.findByText(t("agents.appControl.records"))).toBeTruthy();
      expect(container.querySelectorAll("details")).toHaveLength(0);
      fireEvent.click(screen.getByText(t("agents.auditTable.ws.smb_client.title")).closest("tr")!);
      expect(await screen.findByText(t("agents.appControl.records"))).toBeTruthy();
      expect(container.querySelectorAll("details")).toHaveLength(0);
    },
  );

  it("omits rows for hidden, unsupported, or missing Sysmon checks, and shows dash on failed inspection without breaking other rows", async () => {
    const observed = "2026-12-20T09:59:00Z";
    vi.spyOn(api, "previewWorkstationAuditPlan").mockResolvedValue(basePlan);
    vi.spyOn(api, "previewDefender").mockResolvedValue({ state: "unsupported" });
    vi.spyOn(api, "previewAppControl").mockImplementation(async ({ app_control }) => {
      if (app_control === "integrity") {
        return {
          state: "observed", revision: 7, channel: "Microsoft-Windows-CodeIntegrity/Operational",
          subscribed: false, fresh_seconds: 900,
          observation: { enabled: false, owner: "ok", management: "none", status: "unsupported", supported: [], observed_at: observed, from_utc: observed, events: [] },
        };
      }
      return { state: "unsupported" };
    });
    vi.spyOn(api, "previewWorkstationSysmon").mockResolvedValue({ state: "missing", enabled: false, can_stop: false });
    vi.spyOn(api, "previewFirewallAuditPlan").mockResolvedValue(makeFirewallPlan({ blocking_reason: "unsupported" }));

    renderControls();
    await screen.findByText(t("agents.auditTable.ws.logons_sessions.title"));
    await waitFor(() => {
      expect(screen.queryByText(t("agents.auditTable.ws.defender.title"))).toBeNull();
      expect(screen.queryByText(t("agents.auditTable.ws.app_control.title"))).toBeNull();
      expect(screen.queryByText(t("agents.auditTable.ws.outlook_ntlm.title"))).toBeNull();
      expect(screen.queryByText(t("agents.auditTable.ws.smb_client.title"))).toBeNull();
      expect(screen.queryByText(t("agents.auditTable.ws.sysmon.title"))).toBeNull();
      expect(screen.queryByText(t("agents.auditTable.row.firewall.title"))).toBeNull();
    });

    cleanup();
    vi.spyOn(api, "previewWorkstationAuditPlan")
      .mockResolvedValueOnce(basePlan)
      .mockResolvedValueOnce({ ...basePlan, can_apply: true, resulting_groups: ["logons", "session_connections", "local_admins", "local_accounts"] });
    const applyWs = vi.spyOn(api, "applyWorkstationAuditPlan").mockResolvedValue(savedRevision);
    vi.spyOn(api, "previewDefender").mockRejectedValue(new Error("boom"));
    vi.spyOn(api, "previewAppControl").mockImplementation(async ({ app_control }) => {
      if (app_control === "outlook_ntlm") throw new Error("boom");
      return { state: "hidden" };
    });
    vi.spyOn(api, "previewWorkstationSysmon").mockRejectedValue(new Error("boom"));
    vi.spyOn(api, "previewFirewallAuditPlan").mockRejectedValue(new Error("boom"));

    renderControls();
    for (const key of [
      "agents.auditTable.ws.defender.title",
      "agents.auditTable.ws.outlook_ntlm.title",
      "agents.auditTable.ws.sysmon.title",
      "agents.auditTable.row.firewall.title",
    ] as const) {
      const row = (await screen.findByText(t(key))).closest("tr")!;
      expect(within(row).getByText("—")).toBeTruthy();
    }
    // Standard row still works despite failures in the other rows.
    fireEvent.click(screen.getByRole("switch", { name: t("agents.auditTable.ws.local_accounts.title") }));
    await waitFor(() => expect(applyWs).toHaveBeenCalledOnce());
  });

  it("disables Defender, Sigma, App Control, Sysmon, and Firewall controls when canManage is false or report is stale", async () => {
    const observed = "2026-12-20T09:59:00Z";
    const planWithProcesses: WorkstationAuditPlan = {
      ...basePlan,
      groups: [
        ...basePlan.groups,
        {
          group: "processes", event_ids: [4688], unavailable: null, checks: [
            { name: "process_creation", success: true, failure: false, actual_success: true, actual_failure: false, state: "ok", policy_name: null },
          ],
        },
      ],
    };
    vi.spyOn(api, "previewWorkstationAuditPlan").mockResolvedValue(planWithProcesses);
    vi.spyOn(api, "previewDefender").mockResolvedValue({ state: "off", enabled: false, can_apply: true, plan_sha256: "d".repeat(64) });
    vi.spyOn(api, "previewAppControl").mockImplementation(async ({ app_control }) => app_control === "integrity" ? {
      state: "observed", revision: 7, channel: "Microsoft-Windows-CodeIntegrity/Operational",
      subscribed: false, can_probe: true, can_subscribe: true, fresh_seconds: 900,
      observation: { enabled: true, owner: "ok", management: "none", status: "available", supported: [3076], observed_at: observed, from_utc: observed, events: [] },
    } : { state: "hidden" });
    vi.spyOn(api, "previewWorkstationSysmon").mockResolvedValue({ state: "available", enabled: false, can_probe: true, can_subscribe: true, limit: 20 });
    vi.spyOn(api, "previewWorkstationSigma").mockResolvedValue({ state: "off", enabled: false, can_apply: true, plan_sha256: "s".repeat(64) });
    vi.spyOn(api, "previewFirewallAuditPlan").mockResolvedValue(makeFirewallPlan({
      blocking_reason: null, observed_at: observed,
      current_groups: [{ name: "firewall_blocks", event_ids: [5157], selected_ids: [], selected: false }],
      checks: [{ name: "filtering_platform_connection", current_mask: 0, target_mask: 2, state: "missing", owned: false }],
    }));

    renderControls({ canManage: false });
    expect(await screen.findByRole("switch", { name: t("agents.auditTable.ws.defender.title") })).toHaveProperty("disabled", true);

    fireEvent.click(screen.getByText(t("agents.auditTable.ws.processes.title")).closest("tr")!);
    expect(await screen.findByRole("switch", { name: t("agents.auditTable.optional.sigma.title") })).toHaveProperty("disabled", true);

    fireEvent.click(screen.getByText(t("agents.auditTable.ws.app_control.title")).closest("tr")!);
    expect(await screen.findByRole("button", { name: t("agents.appControl.probe") })).toHaveProperty("disabled", true);
    expect(screen.getByRole("button", { name: t("agents.appControl.subscribe") })).toHaveProperty("disabled", true);

    fireEvent.click(screen.getByText(t("agents.auditTable.ws.sysmon.title")).closest("tr")!);
    expect(await screen.findByRole("button", { name: t("agents.sysmon.probe") })).toHaveProperty("disabled", true);
    expect(screen.getByRole("button", { name: t("agents.sysmon.subscribe") })).toHaveProperty("disabled", true);

    fireEvent.click(screen.getByText(t("agents.auditTable.row.firewall.title")).closest("tr")!);
    expect(await screen.findByRole("switch", { name: t("agents.auditPlan.firewall_blocks") })).toHaveProperty("disabled", true);
    expect(screen.getByRole("button", { name: t("agents.firewallAudit.previewCollection") })).toHaveProperty("disabled", true);
    expect(screen.getByRole("button", { name: t("agents.firewallAudit.previewWindows") })).toHaveProperty("disabled", true);

    cleanup();
    vi.spyOn(api, "previewWorkstationAuditPlan").mockResolvedValue({
      ...planWithProcesses, blocking_reason: "agent_check_pending", observed_at: null,
    });
    renderControls({ canManage: true });
    expect(await screen.findByRole("switch", { name: t("agents.auditTable.ws.defender.title") })).toHaveProperty("disabled", true);
    fireEvent.click(screen.getByText(t("agents.auditTable.ws.processes.title")).closest("tr")!);
    expect(await screen.findByRole("switch", { name: t("agents.auditTable.optional.sigma.title") })).toHaveProperty("disabled", true);
  });

  it("reaches Defender start/stop and Sigma on/off through the table with preview, confirmation, and plan_sha256", async () => {
    const planWithProcesses: WorkstationAuditPlan = {
      ...basePlan,
      groups: [
        ...basePlan.groups,
        {
          group: "processes", event_ids: [4688], unavailable: null, checks: [
            { name: "process_creation", success: true, failure: false, actual_success: true, actual_failure: false, state: "ok", policy_name: null },
          ],
        },
      ],
    };
    vi.spyOn(api, "previewWorkstationAuditPlan").mockResolvedValue(planWithProcesses);

    let defenderEnabled = false;
    const defenderPreview = vi.spyOn(api, "previewDefender").mockImplementation(async ({ defender_observation }) => ({
      state: defenderEnabled ? "observed" : "off",
      enabled: defenderEnabled,
      can_apply: defender_observation !== null,
      plan_sha256: defender_observation ? "1".repeat(64) : "2".repeat(64),
    }));
    const defenderApply = vi.spyOn(api, "applyDefender").mockImplementation(async ({ defender_observation }) => {
      const next = Boolean(defender_observation);
      defenderEnabled = next;
      return { status: "saved", enabled: next };
    });

    let sigmaEnabled = false;
    const sigmaPreview = vi.spyOn(api, "previewWorkstationSigma").mockImplementation(async ({ sigma_4688 }) => ({
      state: sigmaEnabled ? "active" : "off",
      enabled: sigmaEnabled,
      can_enable: !sigmaEnabled,
      can_stop: sigmaEnabled,
      can_apply: sigma_4688 !== null,
      plan_sha256: sigma_4688 ? "3".repeat(64) : "4".repeat(64),
    }));
    const sigmaApply = vi.spyOn(api, "applyWorkstationSigma").mockImplementation(async ({ sigma_4688 }) => {
      const next = Boolean(sigma_4688);
      sigmaEnabled = next;
      return { status: "saved", enabled: next };
    });

    renderControls();
    const defenderSwitch = await screen.findByRole("switch", { name: t("agents.auditTable.ws.defender.title") });
    await waitFor(() => expect(defenderSwitch).toHaveProperty("disabled", false));

    // Defender start
    fireEvent.click(defenderSwitch);
    const startDialog = await screen.findByRole("dialog");
    expect(defenderPreview).toHaveBeenLastCalledWith({ agent_id: baseAgent.id, expected_revision: 7, defender_observation: true });
    expect(defenderApply).not.toHaveBeenCalled();
    fireEvent.click(within(startDialog).getByRole("button", { name: t("agents.defender.confirm") }));
    await waitFor(() => expect(defenderApply).toHaveBeenLastCalledWith({
      agent_id: baseAgent.id, expected_revision: 7, defender_observation: true, plan_sha256: "1".repeat(64),
    }));
    await waitFor(() => expect(defenderSwitch).toHaveProperty("checked", true));

    // Defender stop
    fireEvent.click(defenderSwitch);
    const stopDialog = await screen.findByRole("dialog");
    expect(defenderPreview).toHaveBeenLastCalledWith({ agent_id: baseAgent.id, expected_revision: 7, defender_observation: false });
    fireEvent.click(within(stopDialog).getByRole("button", { name: t("agents.defender.confirm") }));
    await waitFor(() => expect(defenderApply).toHaveBeenLastCalledWith({
      agent_id: baseAgent.id, expected_revision: 7, defender_observation: false, plan_sha256: "2".repeat(64),
    }));
    await waitFor(() => expect(defenderSwitch).toHaveProperty("checked", false));

    // Sigma on & off inside expanded Processes row
    fireEvent.click(screen.getByText(t("agents.auditTable.ws.processes.title")).closest("tr")!);
    const sigmaSwitch = await screen.findByRole("switch", { name: t("agents.auditTable.optional.sigma.title") });
    await waitFor(() => expect(sigmaSwitch).toHaveProperty("disabled", false));

    fireEvent.click(sigmaSwitch);
    const sigmaConfirmOn = await screen.findByRole("button", { name: t("agents.stationSigma.confirm") });
    expect(sigmaPreview).toHaveBeenLastCalledWith({ agent_id: baseAgent.id, expected_revision: 7, sigma_4688: true });
    expect(sigmaApply).not.toHaveBeenCalled();
    fireEvent.click(sigmaConfirmOn);
    await waitFor(() => expect(sigmaApply).toHaveBeenLastCalledWith({
      agent_id: baseAgent.id, expected_revision: 7, sigma_4688: true, plan_sha256: "3".repeat(64),
    }));
    await waitFor(() => expect(sigmaSwitch).toHaveProperty("checked", true));

    fireEvent.click(sigmaSwitch);
    const sigmaConfirmOff = await screen.findByRole("button", { name: t("agents.stationSigma.confirmStop") });
    expect(sigmaPreview).toHaveBeenLastCalledWith({ agent_id: baseAgent.id, expected_revision: 7, sigma_4688: false });
    fireEvent.click(sigmaConfirmOff);
    await waitFor(() => expect(sigmaApply).toHaveBeenLastCalledWith({
      agent_id: baseAgent.id, expected_revision: 7, sigma_4688: false, plan_sha256: "4".repeat(64),
    }));
    await waitFor(() => expect(sigmaSwitch).toHaveProperty("checked", false));
  });

  it("reaches App Control, Outlook NTLM, SMB client, Sysmon, and Firewall actions (including restore_required) through expanded rows", async () => {
    const observed = "2026-12-20T09:59:00Z";
    vi.spyOn(api, "previewWorkstationAuditPlan").mockResolvedValue(basePlan);

    const appControlPreview = vi.spyOn(api, "previewAppControl").mockImplementation(async ({ app_control, action }) => {
      if (app_control === "integrity") {
        return {
          state: "observed", revision: 7, channel: "Microsoft-Windows-CodeIntegrity/Operational",
          subscribed: true, can_probe: true, can_enable: true, can_subscribe: true, can_restore: true,
          can_apply: action !== "inspect", plan_sha256: `ac-${action}`, fresh_seconds: 900,
          observation: {
            enabled: true, owner: "ok", management: "sli", status: "available",
            supported: [3076, 3077, 3089], observed_at: observed, from_utc: observed, events: [],
          },
        };
      }
      if (app_control === "outlook_ntlm") {
        return {
          state: "observed", revision: 7, provider: "Microsoft-Windows-NTLM",
          channel: "Microsoft-Windows-NTLM/Operational", subscribed: false, can_subscribe: true,
          can_apply: action !== "inspect", plan_sha256: `ntlm-${action}`, fresh_seconds: 900,
          observation: {
            provider: "Microsoft-Windows-NTLM", channel: "Microsoft-Windows-NTLM/Operational",
            enabled: true, enhanced_logging: true, owner: "ok", management: "none", status: "available",
            supported: [4020, 4021], observed_at: observed, from_utc: observed, events: [],
          },
        };
      }
      return {
        state: "observed", revision: 7, provider: "Microsoft-Windows-SMBClient",
        channel: "Microsoft-Windows-SMBClient/Security", subscribed: false, can_enable: true,
        can_apply: action !== "inspect", plan_sha256: `smb-${action}`, fresh_seconds: 900,
        observation: {
          provider: "Microsoft-Windows-SMBClient", channel: "Microsoft-Windows-SMBClient/Security",
          enabled: false, event_version: 0, owner: "ok", management: "none", status: "disabled",
          supported: [31017], observed_at: observed, from_utc: observed, events: [],
        },
      };
    });
    const appControlApply = vi.spyOn(api, "applyAppControl").mockImplementation(async ({ action }) => ({
      status: "saved", subscribed: action === "subscribe",
    }));

    const sysmonPreview = vi.spyOn(api, "previewWorkstationSysmon").mockImplementation(async ({ sysmon_1 }) => ({
      state: "available", enabled: true, can_probe: true, can_subscribe: true, can_stop: true,
      can_apply: sysmon_1 !== "inspect", plan_sha256: `sysmon-${sysmon_1}`, limit: 20,
    }));
    const sysmonApply = vi.spyOn(api, "applyWorkstationSysmon").mockImplementation(async ({ sysmon_1 }) => ({
      status: "saved", enabled: sysmon_1 === "subscribe",
    }));

    const fwBase = makeFirewallPlan({
      blocking_reason: null, observed_at: observed,
      current_groups: [{ name: "firewall_blocks", event_ids: [5157], selected_ids: [], selected: false }],
      checks: [{ name: "filtering_platform_connection", current_mask: 0, target_mask: 2, state: "missing", owned: false }],
      can_restore: true, restore_required: true, active_settings: [],
    });
    const fwPreview = vi.spyOn(api, "previewFirewallAuditPlan").mockImplementation(async input =>
      input.action === "inspect" ? fwBase : {
        ...fwBase, can_apply: true, plan_sha256: `fw-${input.action}`,
        event_ids_after: input.action === "collect" ? [5157] : [],
        settings_after: input.action === "manage" ? ["filtering_platform_connection"] : [],
      });
    const fwApply = vi.spyOn(api, "applyFirewallAuditPlan").mockResolvedValue({ policy_revision: 8 });

    renderControls();
    await screen.findByText(t("agents.auditTable.row.firewall.title"));

    // Firewall restore_required is shown as danger status in the table row.
    const fwRow = screen.getByText(t("agents.auditTable.row.firewall.title")).closest("tr")!;
    const fwStatus = within(fwRow).getByText(t("agents.firewallAudit.restoreRequired")).closest(".sli-agent-audit-table__status");
    expect(fwStatus?.getAttribute("data-tone")).toBe("danger");

    // App Control: probe, enable, subscribe, stop, restore.
    fireEvent.click(screen.getByText(t("agents.auditTable.ws.app_control.title")).closest("tr")!);
    for (const action of ["probe", "enable", "subscribe", "stop", "restore"] as const) {
      fireEvent.click(await screen.findByRole("button", { name: t(`agents.appControl.${action}`) }));
      fireEvent.click(await screen.findByRole("button", { name: t("agents.appControl.confirm") }));
      await waitFor(() => expect(appControlApply).toHaveBeenLastCalledWith({
        agent_id: baseAgent.id, expected_revision: 7, app_control: "integrity", action, plan_sha256: `ac-${action}`,
      }));
    }
    expect(appControlPreview).toHaveBeenCalledWith({ agent_id: baseAgent.id, expected_revision: 7, app_control: "integrity", action: "restore" });

    // Outlook NTLM: subscribe.
    fireEvent.click(screen.getByText(t("agents.auditTable.ws.outlook_ntlm.title")).closest("tr")!);
    fireEvent.click(await screen.findByRole("button", { name: t("agents.appControl.subscribe") }));
    fireEvent.click(await screen.findByRole("button", { name: t("agents.appControl.confirm") }));
    await waitFor(() => expect(appControlApply).toHaveBeenLastCalledWith({
      agent_id: baseAgent.id, expected_revision: 7, app_control: "outlook_ntlm", action: "subscribe", plan_sha256: "ntlm-subscribe",
    }));

    // SMB client: enable.
    fireEvent.click(screen.getByText(t("agents.auditTable.ws.smb_client.title")).closest("tr")!);
    fireEvent.click(await screen.findByRole("button", { name: t("agents.appControl.enable") }));
    fireEvent.click(await screen.findByRole("button", { name: t("agents.appControl.confirm") }));
    await waitFor(() => expect(appControlApply).toHaveBeenLastCalledWith({
      agent_id: baseAgent.id, expected_revision: 7, app_control: "smb_client", action: "enable", plan_sha256: "smb-enable",
    }));

    // Sysmon: probe, subscribe, stop.
    fireEvent.click(screen.getByText(t("agents.auditTable.ws.sysmon.title")).closest("tr")!);
    for (const action of ["probe", "subscribe", "stop"] as const) {
      fireEvent.click(await screen.findByRole("button", { name: t(`agents.sysmon.${action}`) }));
      fireEvent.click(await screen.findByRole("button", { name: t(`agents.sysmon.${action}Confirm`) }));
      await waitFor(() => expect(sysmonApply).toHaveBeenLastCalledWith({
        agent_id: baseAgent.id, expected_revision: 7, sysmon_1: action, plan_sha256: `sysmon-${action}`,
      }));
    }
    expect(sysmonPreview).toHaveBeenCalledWith({ agent_id: baseAgent.id, expected_revision: 7, sysmon_1: "stop" });

    // Firewall: collect, manage, restore.
    fireEvent.click(fwRow);
    fireEvent.click(await screen.findByRole("switch", { name: t("agents.auditPlan.firewall_blocks") }));
    fireEvent.click(screen.getByRole("button", { name: t("agents.firewallAudit.previewCollection") }));
    fireEvent.click(await screen.findByRole("button", { name: t("agents.firewallAudit.confirmCollection") }));
    await waitFor(() => expect(fwApply).toHaveBeenLastCalledWith({
      agent_id: baseAgent.id, expected_revision: 7, action: "collect", groups: ["firewall_blocks"], plan_sha256: "fw-collect",
    }));

    cleanup();
    renderControls();
    fireEvent.click((await screen.findByText(t("agents.auditTable.row.firewall.title"))).closest("tr")!);
    fireEvent.click(await screen.findByRole("switch", { name: t("agents.auditSubcategory.filtering_platform_connection") }));
    fireEvent.click(screen.getByRole("button", { name: t("agents.firewallAudit.previewWindows") }));
    fireEvent.click(await screen.findByRole("button", { name: t("agents.firewallAudit.confirmWindows") }));
    await waitFor(() => expect(fwApply).toHaveBeenLastCalledWith({
      agent_id: baseAgent.id, expected_revision: 7, action: "manage", groups: ["filtering_platform_connection"], plan_sha256: "fw-manage",
    }));

    cleanup();
    renderControls();
    fireEvent.click((await screen.findByText(t("agents.auditTable.row.firewall.title"))).closest("tr")!);
    fireEvent.click(await screen.findByRole("button", { name: t("agents.firewallAudit.previewRestore") }));
    fireEvent.click(await screen.findByRole("button", { name: t("agents.firewallAudit.confirmRestore") }));
    await waitFor(() => expect(fwApply).toHaveBeenLastCalledWith({
      agent_id: baseAgent.id, expected_revision: 7, action: "restore", groups: [], plan_sha256: "fw-restore",
    }));
    expect(fwPreview).toHaveBeenCalledWith({ agent_id: baseAgent.id, expected_revision: 7, action: "restore", groups: [] });
  });
});
