// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, ApiResponseError, type AgentItem, type AgentWindowsAudit } from "../../api/client";
import type { WorkstationAuditPlan } from "../../api/agent-audit-types";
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
});
