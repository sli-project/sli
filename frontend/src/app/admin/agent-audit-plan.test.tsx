// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, ApiResponseError, type AgentItem, type AgentWindowsAudit } from "../../api/client";
import type { AgentAuditPlan, AgentAuditPlanOption } from "../../api/agent-audit-types";
import { localeRuntime, setLocale, t } from "../../i18n";
import { authenticationPolicyChannel, dcFirewallChannel, smbAuditChannel } from "./agent-actions";
import { AgentAuditTable, DC_AUDIT_ROWS } from "./agent-audit-table";

const ALL_29_SERVER_GROUPS = [
  "logons", "accounts", "share_changes", "directory_changes", "adws_connections",
  "certificate_templates_sacl", "dpapi_activity", "dpapi_backup_key_sacl",
  "replication", "policy_changes", "scheduled_tasks", "processes", "powershell",
  "dns", "dns_records", "dfsr", "ldap_audit", "kerberos_certificates",
  "group_policy", "dc_laps", "ntlm_dc", "authentication_policies", "smb_server_audit",
  "boot_configuration", "code_integrity", "device_installation",
  "firewall_policy", "firewall_blocks", "firewall_operational",
] as const;

const baseAgent: AgentItem & { windows_audit: AgentWindowsAudit } = {
  id: "00000000-0000-4000-8000-000000000001",
  host_id: "00000000-0000-4000-8000-000000000002",
  status: "active",
  last_seen: "2026-12-20T10:00:00Z",
  policy_revision: 7,
  applied_policy_revision: 7,
  rights_probe: { dc_audit_client_v1: true, windows_audit_group_off_v1: true },
  certificates: [],
  assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: {} }],
  audit_plan_ready: true,
  machine_role: "domain_controller",
  admin_events_v1: true,
  dc_dpapi_audit_v1: true,
  dc_dpapi_backup_key_v1: true,
  dc_certificate_templates_v1: true,
  dc_adws_v1: true,
  dc_optional_logs: true,
  dc_ntlm_v1: true,
  dc_auth_smb_v1: true,
  dc_auth_smb_manage_v1: true,
  host_integrity_audit_v1: true,
  dc_firewall_audit_v1: true,
  collection_policy: {
    state: "active", interval_seconds: 60, batch_size: 32, rate_limit_per_minute: 120, spool_max_bytes: 65536,
    manage_windows_audit: true, audit_event_channels: true, dc_audit_groups: ["scheduled_tasks"],
  },
  windows_audit: {
    policy_revision: 7, reported_at: "2026-12-20T10:00:00Z", checked_at: "2026-12-20T09:59:00Z",
    management_state: "applied", command_line_enabled: false, families: {}, dc_audit_support: "v1",
    windows_audit_v2: true,
    dc_audit_groups: ["scheduled_tasks"],
    dc_settings: [
      { name: "Microsoft-Windows-TaskScheduler/Operational", state: "ok", enabled: true },
      { name: "Microsoft-Windows-PowerShell/Operational", state: "missing", enabled: false },
      { name: "powershell_script_block", state: "missing", enabled: false },
      { name: "powershell_module_logging", state: "missing", enabled: false },
    ],
  },
};

const okPlan: AgentAuditPlan = {
  plan_sha256: "a".repeat(64),
  can_apply: true,
  requires_agent_update: false,
  awaiting_current_report: false,
  supports_group_removal: true,
  collection: { allow_event_ids_before: [4624], allow_event_ids_after: [4104, 4624], channels: [] },
  windows: {
    requested: true, flags: [], audit_groups_before: null, audit_groups_after: null,
    event_channels_before: null, event_channels_after: null, requirements: [],
  },
};

const savedRevision = { policy_revision: 8, status: "saved" as const };

const optionsOf = (...groups: string[]): AgentAuditPlanOption[] => groups.map(group => ({
  group,
  managed_event_channels: group === "scheduled_tasks" ? ["Microsoft-Windows-TaskScheduler/Operational"]
    : group === "powershell" ? ["Microsoft-Windows-PowerShell/Operational"]
    : group === "dns" ? ["DNS Server"]
    : group === "dfsr" ? ["DFS Replication"]
    : group === "replication" ? ["Directory Service"]
    : group === "ntlm_dc" ? ["Microsoft-Windows-NTLM/Operational"]
    : group === "dc_laps" ? ["Microsoft-Windows-LAPS/Operational"]
    : group === "dns_records" ? ["Microsoft-Windows-DNSServer/Audit"]
    : group === "authentication_policies" ? [authenticationPolicyChannel]
    : group === "smb_server_audit" ? [smbAuditChannel]
    : group === "firewall_operational" ? [dcFirewallChannel]
    : [],
}));

beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
});

afterEach(() => {
  cleanup();
  setLocale("ru");
  vi.restoreAllMocks();
});

describe("AgentAuditTable", () => {
  it.each(["ru", "en"] as const)("renders one table with switches, no checkboxes, no Why or unconfirmed text (%s)", locale => {
    setLocale(locale);
    const agent: AgentItem = {
      ...baseAgent,
      windows_audit: {
        ...baseAgent.windows_audit,
        families: {
          domain_controller: {
            state: "ok", non_security_channels: [], required: [
              { guid: "g1", subcategory: "other_object_access", state: "ok", success: true, failure: false, actual_success: true, actual_failure: false },
            ],
          },
        },
      },
    };
    render(<AgentAuditTable agent={agent} options={optionsOf("scheduled_tasks", "powershell")} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    expect(screen.getAllByRole("table")).toHaveLength(1);
    expect(screen.queryAllByRole("checkbox")).toHaveLength(0);
    expect(screen.getAllByRole("switch")).toHaveLength(2);
    expect(screen.queryByText(t("agents.auditWhy.column"))).toBeNull();
    expect(screen.queryByText(t("agents.auditPlan.unknown"))).toBeNull();
    expect(screen.getByText(t("agents.auditTable.enabledSummary", { enabled: 1, total: 2 }))).toBeTruthy();
    expect(screen.getByRole("button", { name: t("agents.auditTable.enableAll") })).toBeTruthy();
    expect(screen.getByText(/Проверено|Checked/)).toBeTruthy();
  });

  it("shows exact partial, enabled and unknown statuses and hides Enable all when complete", () => {
    const partialAgent: AgentItem & { windows_audit: AgentWindowsAudit } = {
      ...baseAgent,
      windows_audit: {
        ...baseAgent.windows_audit,
        dc_settings: [
          { name: "Microsoft-Windows-PowerShell/Operational", state: "ok", enabled: true },
          { name: "powershell_script_block", state: "ok", enabled: true },
          { name: "powershell_module_logging", state: "missing", enabled: false },
        ],
      },
    };
    const view = render(<AgentAuditTable agent={partialAgent} options={optionsOf("powershell")} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    expect(screen.getByText(t("agents.auditTable.disabledPartial", { disabled: 1, total: 3 }))).toBeTruthy();
    expect(screen.getByRole("button", { name: t("agents.auditTable.enableAll") })).toBeTruthy();

    view.rerender(<AgentAuditTable agent={{
      ...partialAgent,
      windows_audit: {
        ...partialAgent.windows_audit,
        dc_settings: [
          { name: "Microsoft-Windows-PowerShell/Operational", state: "ok", enabled: true },
          { name: "powershell_script_block", state: "ok", enabled: true },
          { name: "powershell_module_logging", state: "ok", enabled: true },
        ],
      },
    }} options={optionsOf("powershell")} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    expect(screen.getByText(t("agents.auditTable.enabled"))).toBeTruthy();
    expect(screen.queryByRole("button", { name: t("agents.auditTable.enableAll") })).toBeNull();

    view.rerender(<AgentAuditTable agent={{ ...baseAgent, windows_audit: undefined, audit_plan_ready: false }} options={optionsOf("powershell")} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    const psRow = screen.getByText(t("agents.auditTable.row.powershell.title")).closest("tr")!;
    expect(within(psRow).getByText("—")).toBeTruthy();
    expect(screen.queryByText(/Включено 0 из/)).toBeNull();
  });

  it("keeps last report states and count when report is from previous revision with audit_plan_ready false, disables switches and Enable all, and hides count when no report exists", () => {
    const previousReportAgent: AgentItem = {
      ...baseAgent,
      policy_revision: 8,
      applied_policy_revision: 7,
      audit_plan_ready: false,
      windows_audit: {
        ...baseAgent.windows_audit,
        policy_revision: 7,
        families: {
          domain_controller: {
            state: "ok", non_security_channels: [], required: [
              { guid: "g1", subcategory: "other_object_access", state: "ok", success: true, failure: false, actual_success: true, actual_failure: false, enabled_at: "2026-12-20T09:59:00Z" },
            ],
          },
        },
      },
    };
    const view = render(<AgentAuditTable agent={previousReportAgent} options={optionsOf("scheduled_tasks", "powershell")} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    expect(screen.getByText(t("agents.auditTable.enabledSummary", { enabled: 1, total: 2 }))).toBeTruthy();
    expect(screen.getByText(t("agents.auditTable.enabled"))).toBeTruthy();
    expect(screen.getByText(t("agents.auditTable.disabled"))).toBeTruthy();
    expect(screen.getByRole("switch", { name: t("agents.auditTable.row.scheduled_tasks.title") })).toHaveProperty("disabled", true);
    expect(screen.getByRole("switch", { name: t("agents.auditTable.row.powershell.title") })).toHaveProperty("disabled", true);
    expect(screen.getByRole("button", { name: t("agents.auditTable.enableAll") })).toHaveProperty("disabled", true);

    fireEvent.click(screen.getByText(t("agents.auditTable.row.scheduled_tasks.title")).closest("tr")!);
    const details = screen.getByRole("group", { name: t("agents.auditTable.row.scheduled_tasks.title") });
    expect(within(details).getAllByText("SLI").length).toBeGreaterThanOrEqual(1);

    view.rerender(<AgentAuditTable agent={{ ...baseAgent, windows_audit: undefined, audit_plan_ready: false }} options={optionsOf("scheduled_tasks", "powershell")} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    expect(screen.queryByText(/Включено \d+ из \d+/)).toBeNull();
    expect(screen.getAllByText("—").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByRole("switch", { name: t("agents.auditTable.row.scheduled_tasks.title") })).toHaveProperty("disabled", true);
    expect(screen.getByRole("button", { name: t("agents.auditTable.enableAll") })).toHaveProperty("disabled", true);
  });

  it("sends only active groups in remove_groups for a multi-group row (DPAPI keys) and disables switch when no group is removable", async () => {
    const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue({ ...okPlan, remove_groups: ["dpapi_activity"] });
    const apply = vi.spyOn(api, "applyAgentAuditPlan").mockResolvedValue(savedRevision);
    const onSaved = vi.fn().mockResolvedValue(undefined);
    const dpapiAgent: AgentItem = {
      ...baseAgent,
      assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: { allow_event_ids: [4624, 4692, 4693] } }],
      collection_policy: {
        ...baseAgent.collection_policy!,
        dc_audit_groups: ["dpapi_activity"],
      },
      windows_audit: {
        ...baseAgent.windows_audit,
        families: {
          domain_controller: {
            state: "ok", non_security_channels: [], required: [
              { guid: "g-dpapi", subcategory: "dpapi_activity", state: "ok", success: true, failure: true, actual_success: true, actual_failure: true },
              { guid: "g-dsa", subcategory: "directory_service_access", state: "ok", success: true, failure: false, actual_success: true, actual_failure: false },
            ],
          },
        },
        dc_settings: [
          { name: "dpapi_backup_key_sacl", state: "ok", enabled: true },
        ],
      },
    };
    const view = render(<AgentAuditTable agent={dpapiAgent} options={optionsOf("dpapi_activity", "dpapi_backup_key_sacl")} canManage timeZone="UTC" onSaved={onSaved}/>);
    const sw = () => screen.getByRole("switch", { name: t("agents.auditTable.row.dpapi.title") });
    expect(sw()).toHaveProperty("checked", true);
    expect(sw()).toHaveProperty("disabled", false);
    fireEvent.click(sw());

    await waitFor(() => expect(preview).toHaveBeenCalledWith({
      agent_id: baseAgent.id,
      expected_revision: 7,
      groups: [],
      windows: null,
      remove_groups: ["dpapi_activity"],
    }));
    await waitFor(() => expect(apply).toHaveBeenCalledWith({
      agent_id: baseAgent.id,
      expected_revision: 7,
      groups: [],
      windows: null,
      remove_groups: ["dpapi_activity"],
      plan_sha256: okPlan.plan_sha256,
    }));

    view.rerender(<AgentAuditTable agent={{
      ...dpapiAgent,
      assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: { allow_event_ids: [4624] } }],
      collection_policy: { ...dpapiAgent.collection_policy!, dc_audit_groups: [] },
    }} options={optionsOf("dpapi_activity", "dpapi_backup_key_sacl")} canManage timeZone="UTC" onSaved={onSaved}/>);
    expect(sw()).toHaveProperty("checked", true);
    expect(sw()).toHaveProperty("disabled", true);
  });

  it("disables policy-controlled rows, shows policy name or fallback, and skips them plus optional flags in Enable all", async () => {
    const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(okPlan);
    const apply = vi.spyOn(api, "applyAgentAuditPlan").mockResolvedValue(savedRevision);
    const onSaved = vi.fn().mockResolvedValue(undefined);
    const agent: AgentItem = {
      ...baseAgent,
      windows_audit: {
        ...baseAgent.windows_audit,
        families: {
          domain_controller: {
            state: "managed_by_gpo", non_security_channels: [], required: [
              { guid: "g-proc", subcategory: "process_creation", state: "managed_by_gpo", policy_name: "Default Domain Controllers Policy", success: true, failure: false, actual_success: true, actual_failure: false },
              { guid: "g-term", subcategory: "process_termination", state: "ok", success: true, failure: false, actual_success: true, actual_failure: false },
              { guid: "g-ext", subcategory: "security_system_extension", state: "ok", success: true, failure: false, actual_success: true, actual_failure: false },
              { guid: "g-pnp", subcategory: "pnp_activity", state: "managed_by_gpo", policy_name: null, success: true, failure: false, actual_success: false, actual_failure: false },
              { guid: "g-ds-ch", subcategory: "directory_service_changes", state: "missing", success: true, failure: false, actual_success: false, actual_failure: false },
              { guid: "g-ds-ac", subcategory: "directory_service_access", state: "missing", success: true, failure: false, actual_success: false, actual_failure: false },
            ],
          },
        },
        dc_settings: [
          { name: "DNS Server", state: "missing", enabled: false },
        ],
      },
    };
    render(<AgentAuditTable
      agent={agent}
      options={optionsOf("processes", "device_installation", "directory_changes", "adws_connections", "dns", "firewall_blocks")}
      canManage timeZone="UTC" onSaved={onSaved}
    />);

    expect(screen.getByRole("switch", { name: t("agents.auditTable.row.processes.title") })).toHaveProperty("disabled", true);
    expect(screen.getByText(/Default Domain Controllers Policy/)).toBeTruthy();
    expect(screen.getByRole("switch", { name: t("agents.auditTable.row.device_installation.title") })).toHaveProperty("disabled", true);
    expect(screen.getByText(new RegExp(t("agents.auditTable.managedByGpo")))).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: t("agents.auditTable.enableAll") }));
    await waitFor(() => expect(preview).toHaveBeenCalledTimes(1));
    const sent = preview.mock.calls[0][0];
    expect(sent.groups).toEqual(["directory_changes", "dns"]);
    expect(sent.groups).not.toContain("processes");
    expect(sent.groups).not.toContain("device_installation");
    expect(sent.groups).not.toContain("adws_connections");
    expect(sent.groups).not.toContain("firewall_blocks");
    expect(sent.windows?.audit_process_command_line).toBeUndefined();
    expect(sent.windows?.audit_adws_connections).toBeUndefined();
    await waitFor(() => expect(apply).toHaveBeenCalledWith(expect.objectContaining({
      plan_sha256: okPlan.plan_sha256,
      groups: ["directory_changes", "dns"],
    })));
  });

  it("enables a row via preview then apply with plan_sha256 and waits for the agent report instead of flipping optimistically", async () => {
    const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(okPlan);
    const apply = vi.spyOn(api, "applyAgentAuditPlan").mockResolvedValue(savedRevision);
    const onSaved = vi.fn().mockResolvedValue(undefined);
    const view = render(<AgentAuditTable agent={baseAgent} options={optionsOf("powershell")} canManage timeZone="UTC" onSaved={onSaved}/>);

    const sw = () => screen.getByRole("switch", { name: t("agents.auditTable.row.powershell.title") });
    expect(sw()).toHaveProperty("checked", false);
    fireEvent.click(sw());

    await waitFor(() => expect(preview).toHaveBeenCalledWith({
      agent_id: baseAgent.id,
      expected_revision: 7,
      groups: ["powershell"],
      windows: {
        audit_event_channels: true,
        audit_powershell_script_block: true,
        audit_powershell_modules: true,
      },
    }));
    await waitFor(() => expect(apply).toHaveBeenCalledWith({
      agent_id: baseAgent.id,
      expected_revision: 7,
      groups: ["powershell"],
      windows: {
        audit_event_channels: true,
        audit_powershell_script_block: true,
        audit_powershell_modules: true,
      },
      plan_sha256: okPlan.plan_sha256,
    }));
    expect(onSaved).toHaveBeenCalledTimes(1);
    expect(screen.getByText(t("agents.auditTable.enabling"))).toBeTruthy();
    expect(sw()).toHaveProperty("checked", false);
    expect(sw()).toHaveProperty("disabled", true);

    view.rerender(<AgentAuditTable agent={{
      ...baseAgent,
      policy_revision: 8,
      applied_policy_revision: 8,
      windows_audit: {
        ...baseAgent.windows_audit,
        policy_revision: 8,
        dc_settings: [
          { name: "Microsoft-Windows-PowerShell/Operational", state: "ok", enabled: true },
          { name: "powershell_script_block", state: "ok", enabled: true },
          { name: "powershell_module_logging", state: "ok", enabled: true },
        ],
      },
    }} options={optionsOf("powershell")} canManage timeZone="UTC" onSaved={onSaved}/>);
    expect(screen.getByText(t("agents.auditTable.enabled"))).toBeTruthy();
    expect(sw()).toHaveProperty("checked", true);
    expect(sw()).toHaveProperty("disabled", false);
  });

  it("disables an enabled row with remove_groups and waits for the agent report without flipping off at once", async () => {
    const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue({ ...okPlan, remove_groups: ["scheduled_tasks"] });
    const apply = vi.spyOn(api, "applyAgentAuditPlan").mockResolvedValue(savedRevision);
    const onSaved = vi.fn().mockResolvedValue(undefined);
    const enabledAgent: AgentItem = {
      ...baseAgent,
      windows_audit: {
        ...baseAgent.windows_audit,
        families: {
          domain_controller: {
            state: "ok", non_security_channels: [], required: [
              { guid: "g1", subcategory: "other_object_access", state: "ok", success: true, failure: false, actual_success: true, actual_failure: false },
            ],
          },
        },
      },
    };
    render(<AgentAuditTable agent={enabledAgent} options={optionsOf("scheduled_tasks")} canManage timeZone="UTC" onSaved={onSaved}/>);
    const sw = () => screen.getByRole("switch", { name: t("agents.auditTable.row.scheduled_tasks.title") });
    expect(sw()).toHaveProperty("checked", true);
    fireEvent.click(sw());

    await waitFor(() => expect(preview).toHaveBeenCalledWith({
      agent_id: baseAgent.id,
      expected_revision: 7,
      groups: [],
      windows: null,
      remove_groups: ["scheduled_tasks"],
    }));
    await waitFor(() => expect(apply).toHaveBeenCalledWith({
      agent_id: baseAgent.id,
      expected_revision: 7,
      groups: [],
      windows: null,
      remove_groups: ["scheduled_tasks"],
      plan_sha256: okPlan.plan_sha256,
    }));
    expect(screen.getByText(t("agents.auditTable.disabling"))).toBeTruthy();
    expect(sw()).toHaveProperty("checked", true);
    expect(sw()).toHaveProperty("disabled", true);
  });

  it("requires windows_audit_group_off_v1, dc_audit_client_v1 and windows_audit_v2 to enable switch-off on an enabled row", () => {
    const enabledAgent: AgentItem & { windows_audit: AgentWindowsAudit } = {
      ...baseAgent,
      windows_audit: {
        ...baseAgent.windows_audit,
        families: {
          domain_controller: {
            state: "ok", non_security_channels: [], required: [
              { guid: "g1", subcategory: "other_object_access", state: "ok", success: true, failure: false, actual_success: true, actual_failure: false },
            ],
          },
        },
      },
    };
    const sw = () => screen.getByRole("switch", { name: t("agents.auditTable.row.scheduled_tasks.title") });

    const view = render(<AgentAuditTable agent={{
      ...enabledAgent,
      rights_probe: { dc_audit_client_v1: true },
    }} options={optionsOf("scheduled_tasks")} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    expect(sw()).toHaveProperty("checked", true);
    expect(sw()).toHaveProperty("disabled", true);

    view.rerender(<AgentAuditTable agent={{
      ...enabledAgent,
      rights_probe: { dc_audit_client_v1: true, windows_audit_group_off_v1: false },
    }} options={optionsOf("scheduled_tasks")} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    expect(sw()).toHaveProperty("disabled", true);

    view.rerender(<AgentAuditTable agent={{
      ...enabledAgent,
      rights_probe: { windows_audit_group_off_v1: true },
    }} options={optionsOf("scheduled_tasks")} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    expect(sw()).toHaveProperty("disabled", true);

    view.rerender(<AgentAuditTable agent={{
      ...enabledAgent,
      windows_audit: { ...enabledAgent.windows_audit, windows_audit_v2: false },
    }} options={optionsOf("scheduled_tasks")} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    expect(sw()).toHaveProperty("disabled", true);

    view.rerender(<AgentAuditTable agent={enabledAgent} options={optionsOf("scheduled_tasks")} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    expect(sw()).toHaveProperty("disabled", false);
  });

  it.each(["ru", "en"] as const)("shows disableFailed and upgrade reason when switch-off preview answers supports_group_removal false (%s)", async locale => {
    setLocale(locale);
    const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue({
      ...okPlan, supports_group_removal: false, can_apply: false,
    });
    const apply = vi.spyOn(api, "applyAgentAuditPlan").mockResolvedValue(savedRevision);
    const enabledAgent: AgentItem = {
      ...baseAgent,
      windows_audit: {
        ...baseAgent.windows_audit,
        families: {
          domain_controller: {
            state: "ok", non_security_channels: [], required: [
              { guid: "g1", subcategory: "other_object_access", state: "ok", success: true, failure: false, actual_success: true, actual_failure: false },
            ],
          },
        },
      },
    };
    render(<AgentAuditTable agent={enabledAgent} options={optionsOf("scheduled_tasks")} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    const sw = () => screen.getByRole("switch", { name: t("agents.auditTable.row.scheduled_tasks.title") });
    fireEvent.click(sw());
    await waitFor(() => expect(preview).toHaveBeenCalledTimes(1));
    expect(apply).not.toHaveBeenCalled();
    expect(await screen.findByText(t("agents.auditTable.disableFailed"))).toBeTruthy();
    expect(screen.queryByText(t("agents.auditTable.enableFailed"))).toBeNull();
    expect(screen.getByRole("alert").textContent).toContain(t("agents.auditPlan.upgrade"));
    await waitFor(() => expect(sw()).toHaveProperty("disabled", true));
  });

  it("shows refusal reason and Retry on apply failure, reloads on stale revision conflict, and retries with the new expected_revision", async () => {
    const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(okPlan);
    const apply = vi.spyOn(api, "applyAgentAuditPlan")
      .mockRejectedValueOnce(new ApiResponseError(409, "agent_policy_revision_conflict"))
      .mockResolvedValueOnce({ policy_revision: 9, status: "saved" as const });
    const onSaved = vi.fn().mockResolvedValue(undefined);

    const view = render(<AgentAuditTable agent={baseAgent} options={optionsOf("powershell")} canManage timeZone="UTC" onSaved={onSaved}/>);
    fireEvent.click(screen.getByRole("switch", { name: t("agents.auditTable.row.powershell.title") }));

    expect(await screen.findByText(t("agents.auditTable.enableFailed"))).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toContain(t("agents.auditPlan.stale"));
    expect(onSaved).toHaveBeenCalledTimes(1);

    view.rerender(<AgentAuditTable agent={{
      ...baseAgent,
      policy_revision: 8,
      applied_policy_revision: 8,
      windows_audit: { ...baseAgent.windows_audit, policy_revision: 8 },
    }} options={optionsOf("powershell")} canManage timeZone="UTC" onSaved={onSaved}/>);

    fireEvent.click(screen.getAllByRole("button", { name: t("agents.auditTable.retry") })[0]);
    await waitFor(() => expect(apply).toHaveBeenCalledTimes(2));
    expect(preview).toHaveBeenLastCalledWith(expect.objectContaining({ expected_revision: 8 }));
    expect(apply).toHaveBeenLastCalledWith(expect.objectContaining({ expected_revision: 8, plan_sha256: okPlan.plan_sha256 }));
  });

  it("disables controls without manage rights, expands one row via click/Enter/Space, and never expands when toggling switch", () => {
    const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(okPlan);
    const apply = vi.spyOn(api, "applyAgentAuditPlan").mockResolvedValue(savedRevision);
    const view = render(<AgentAuditTable agent={baseAgent} options={optionsOf("powershell", "dns")} canManage={false} timeZone="UTC" onSaved={vi.fn()}/>);

    expect(screen.getByRole("switch", { name: t("agents.auditTable.row.powershell.title") })).toHaveProperty("disabled", true);
    expect(screen.getByRole("button", { name: t("agents.auditTable.enableAll") })).toHaveProperty("disabled", true);

    view.rerender(<AgentAuditTable agent={baseAgent} options={optionsOf("powershell", "dns")} canManage timeZone="UTC" onSaved={vi.fn()}/>);

    const psRow = screen.getByText(t("agents.auditTable.row.powershell.title")).closest("tr")!;
    const dnsRow = screen.getByText(t("agents.auditTable.row.dns.title")).closest("tr")!;

    fireEvent.click(psRow);
    expect(screen.getByRole("group", { name: t("agents.auditTable.row.powershell.title") })).toBeTruthy();

    fireEvent.keyDown(dnsRow, { key: "Enter" });
    expect(screen.queryByRole("group", { name: t("agents.auditTable.row.powershell.title") })).toBeNull();
    expect(screen.getByRole("group", { name: t("agents.auditTable.row.dns.title") })).toBeTruthy();

    fireEvent.keyDown(dnsRow, { key: " " });
    expect(screen.queryByRole("group", { name: t("agents.auditTable.row.dns.title") })).toBeNull();

    fireEvent.click(screen.getByRole("switch", { name: t("agents.auditTable.row.dns.title") }));
    expect(screen.queryByRole("group", { name: t("agents.auditTable.row.dns.title") })).toBeNull();
    expect(preview).toHaveBeenCalledTimes(1);
    expect(apply).not.toThrow();
  });

  it("maps every one of the 29 server groups to exactly one row and hides rows without offered groups", () => {
    const seen = new Map<string, string[]>();
    for (const row of DC_AUDIT_ROWS) {
      const members = [...row.groups, ...(row.optionalGroup ? [row.optionalGroup] : [])];
      for (const group of members) {
        seen.set(group, [...(seen.get(group) ?? []), row.key]);
      }
    }
    for (const group of ALL_29_SERVER_GROUPS) {
      expect(seen.get(group), `group ${group}`).toHaveLength(1);
    }
    expect(seen.size).toBe(ALL_29_SERVER_GROUPS.length);

    render(<AgentAuditTable agent={baseAgent} options={optionsOf("dns")} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    expect(screen.getAllByRole("switch")).toHaveLength(1);
    expect(screen.getByText(t("agents.auditTable.row.dns.title"))).toBeTruthy();
    expect(screen.queryByText(t("agents.auditTable.row.powershell.title"))).toBeNull();
  });

  it("places optional switches inside expanded rows with warning and confirmation dialog", async () => {
    const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(okPlan);
    const apply = vi.spyOn(api, "applyAgentAuditPlan").mockResolvedValue(savedRevision);
    render(<AgentAuditTable
      agent={baseAgent}
      options={optionsOf("processes", "directory_changes", "adws_connections", "firewall_policy", "firewall_blocks")}
      canManage timeZone="UTC" onSaved={vi.fn().mockResolvedValue(undefined)}
    />);

    expect(screen.queryByRole("switch", { name: t("agents.auditTable.optional.commandLine.title") })).toBeNull();
    fireEvent.click(screen.getByText(t("agents.auditTable.row.processes.title")).closest("tr")!);
    expect(screen.getByText(t("agents.auditTable.optional.commandLine.warning"))).toBeTruthy();

    fireEvent.click(screen.getByRole("switch", { name: t("agents.auditTable.optional.commandLine.title") }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(t("agents.auditTable.optional.commandLine.warning"))).toBeTruthy();
    expect(preview).not.toHaveBeenCalled();

    fireEvent.click(within(dialog).getByRole("button", { name: t("agents.auditApply") }));
    await waitFor(() => expect(preview).toHaveBeenCalledWith(expect.objectContaining({
      groups: ["processes"],
      windows: { audit_process_command_line: true },
    })));
    await waitFor(() => expect(apply).toHaveBeenCalledWith(expect.objectContaining({ plan_sha256: okPlan.plan_sha256 })));

    fireEvent.click(screen.getByText(t("agents.auditTable.row.directory_changes.title")).closest("tr")!);
    expect(screen.getByText(t("agents.auditTable.optional.adws.warning"))).toBeTruthy();
    fireEvent.click(screen.getByRole("switch", { name: t("agents.auditTable.optional.adws.title") }));
    const adwsDialog = await screen.findByRole("dialog");
    fireEvent.change(within(adwsDialog).getByRole("spinbutton"), { target: { value: "12" } });
    fireEvent.click(within(adwsDialog).getByRole("button", { name: t("agents.auditApply") }));
    await waitFor(() => expect(preview).toHaveBeenLastCalledWith(expect.objectContaining({
      groups: ["adws_connections"],
      windows: { audit_adws_connections: true, adws_burst_threshold: 12 },
    })));
  });

  it("shows LDAP read-only settings in expanded LDAP row, template write failure clearing on ok, and deep-link expansion", () => {
    const agent: AgentItem & { windows_audit: AgentWindowsAudit } = {
      ...baseAgent,
      windows_audit: {
        ...baseAgent.windows_audit,
        dc_ldap_audit: { interface_events: 2, signing: 2, channel_binding: 1 },
        dc_settings: [
          { name: "Directory Service", state: "ok", enabled: true },
          { name: "certificate_templates_sacl", state: "access_denied", enabled: null, step: "SACL write", hresult: -2147024891 },
        ],
      },
    };
    const view = render(<AgentAuditTable
      agent={agent}
      options={optionsOf("ldap_audit", "certificate_templates_sacl")}
      enable="certificate_templates_sacl"
      canManage timeZone="UTC" onSaved={vi.fn()}
    />);
    const errText = t("agents.templates.write", { code: "0x80070005" });
    expect(screen.getByText(errText)).toBeTruthy();

    view.rerender(<AgentAuditTable
      agent={{
        ...agent,
        windows_audit: {
          ...agent.windows_audit!,
          dc_settings: [
            { name: "Directory Service", state: "ok", enabled: true },
            { name: "certificate_templates_sacl", state: "ok", enabled: true },
          ],
        },
      }}
      options={optionsOf("ldap_audit", "certificate_templates_sacl")}
      enable="certificate_templates_sacl"
      canManage timeZone="UTC" onSaved={vi.fn()}
    />);
    expect(screen.queryByText(errText)).toBeNull();

    fireEvent.click(screen.getByText(t("agents.auditTable.row.ldap_audit.title")).closest("tr")!);
    expect(screen.getByText(t("agents.auditPlan.ldapSigning"))).toBeTruthy();
    expect(screen.getByText(t("agents.auditPlan.ldapRequired"))).toBeTruthy();
    expect(screen.getByText(t("agents.auditPlan.ldapChannelBinding"))).toBeTruthy();
    expect(screen.getAllByText(t("agents.auditPlan.ldapSupported")).length).toBeGreaterThanOrEqual(1);
  });

  it("splits semicolon-delimited GPO policy names and deduplicates them in status and expanded owner cells", () => {
    const agent: AgentItem & { windows_audit: AgentWindowsAudit } = {
      ...baseAgent,
      windows_audit: {
        ...baseAgent.windows_audit,
        families: {
          domain_controller: {
            state: "managed_by_gpo",
            non_security_channels: [],
            required: [
              {
                guid: "g-logon",
                subcategory: "logon",
                state: "managed_by_gpo",
                success: true,
                failure: true,
                actual_success: true,
                actual_failure: false,
                policy_name: "A; B",
              },
              {
                guid: "g-logoff",
                subcategory: "logoff",
                state: "managed_by_gpo",
                success: true,
                failure: false,
                actual_success: true,
                actual_failure: false,
                policy_name: "B",
              },
            ],
          },
        },
      },
    };
    render(<AgentAuditTable agent={agent} options={optionsOf("logons")} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    const row = screen.getByText(t("agents.auditTable.row.logons.title")).closest("tr")!;
    expect(within(row).getByText(`${t("agents.auditTable.disabledPartial", { disabled: 1, total: 6 })}${t("agents.auditTable.policySuffix", { name: "A, B" })}`)).toBeTruthy();
    expect(row.textContent).not.toContain("A; B");
    fireEvent.click(row);
    const details = screen.getByRole("group", { name: t("agents.auditTable.row.logons.title") });
    expect(within(details).getByText("A, B")).toBeTruthy();
    expect(within(details).getByText("B")).toBeTruthy();
    expect(details.textContent).not.toContain("A; B");
  });
});
