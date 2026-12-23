// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, type AgentItem, type AgentWindowsAudit } from "../../api/client";
import type { AgentAuditPlan, AgentAuditPlanOption } from "../../api/agent-audit-types";
import { t, type MessageKey } from "../../i18n";
import { AgentAuditPlanControls } from "./agent-audit-plan";
import { dcFirewallChannel } from "./agent-actions";

const agent: AgentItem & { windows_audit: AgentWindowsAudit } = {
  id: "00000000-0000-4000-8000-000000000001", host_id: "00000000-0000-4000-8000-000000000002", status: "active",
  last_seen: "2026-12-13T10:00:00Z", policy_revision: 7, applied_policy_revision: 7, rights_probe: {}, certificates: [], assigned_modules: [],
  audit_plan_ready: true, machine_role: "domain_controller", dc_dpapi_audit_v1: true,
  collection_policy: { state: "active", interval_seconds: 60, batch_size: 32, rate_limit_per_minute: 120, spool_max_bytes: 65536,
    manage_windows_audit: true, audit_event_channels: true, dc_audit_groups: ["scheduled_tasks"] },
  windows_audit: { policy_revision: 7, reported_at: "2026-12-13T10:00:00Z", checked_at: "2026-12-13T09:59:00Z", management_state: "blocked",
    command_line_enabled: null, families: {}, dc_audit_support: "v1", dc_audit_groups: ["scheduled_tasks"],
    dc_settings: [{ name: "Microsoft-Windows-PowerShell/Operational", state: "managed_by_gpo", enabled: false }] },
};

const plan: AgentAuditPlan = {
  plan_sha256: "a".repeat(64), can_apply: true, requires_agent_update: false, awaiting_current_report: false,
  collection: { allow_event_ids_before: [4624], allow_event_ids_after: [4104, 4624], channels: [
    { name: "Microsoft-Windows-PowerShell/Operational", before: false, after: true, event_ids_before: [], event_ids_after: [4104] },
  ] },
  windows: { requested: false, audit_groups_before: ["scheduled_tasks"], audit_groups_after: ["scheduled_tasks"],
    flags: [], requirements: [], event_channels_before: ["Microsoft-Windows-TaskScheduler/Operational"],
    event_channels_after: ["Microsoft-Windows-TaskScheduler/Operational"] },
};
it("requires explicit ADWS consent before previewing 5156 and its per-DC burst threshold", async () => {
  const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(plan);
  const form = (value: AgentItem) => <AgentAuditPlanControls agent={value}
    options={[{ group: "adws_connections", managed_event_channels: [] }]} canManage timeZone="UTC" onSaved={vi.fn()}/>;
  const view = render(form(agent));
  expect(checkbox("agents.auditPlan.adws_connections")).toHaveProperty("disabled", true);
  expect(screen.getByText(t("agents.auditWhy.findings", {
    findings: t("security.problems.presentation.t109.dc-adws-client.rule"),
  }))).toBeTruthy();
  view.rerender(form({ ...agent, dc_adws_v1: true }));
  fireEvent.click(checkbox("agents.auditPlan.adws_connections"));
  fireEvent.click(checkbox("agents.auditPlan.manage_windows_audit"));
  expect(button("agents.auditPlan.preview")).toHaveProperty("disabled", true);
  fireEvent.click(checkbox("agents.auditPlan.audit_adws_connections"));
  fireEvent.change(screen.getByRole("spinbutton"), { target: { value: "12" } });
  fireEvent.click(button("agents.auditPlan.preview"));
  await waitFor(() => expect(preview).toHaveBeenCalledWith(expect.objectContaining({
    groups: ["adws_connections"], windows: { audit_adws_connections: true, adws_burst_threshold: 12 },
  })));
});

it.each([
  ["dpapi_backup_key_sacl", "dc_dpapi_backup_key_v1", "audit_dpapi_backup_key_sacl"],
  ["certificate_templates_sacl", "dc_certificate_templates_v1", "audit_certificate_templates_sacl"],
] as const)("requires a capable DC and explicit permission to audit or restore %s", async (group, capability, flag) => {
  const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(plan);
  const form = (value: AgentItem) => <AgentAuditPlanControls agent={value} options={[{ group, managed_event_channels: [] }]}
    canManage timeZone="UTC" onSaved={vi.fn()}/>;
  const view = render(form(agent));
  expect(checkbox(`agents.auditPlan.${group}`)).toHaveProperty("disabled", true);
  const dc = { ...agent, [capability]: true };
  view.rerender(form(dc));
  fireEvent.click(checkbox(`agents.auditPlan.${group}`));
  fireEvent.click(checkbox("agents.auditPlan.manage_windows_audit"));
  const consent = checkbox(`agents.auditPlan.${flag}`);
  expect(consent).toHaveProperty("checked", false);
  fireEvent.click(consent);
  fireEvent.click(button("agents.auditPlan.preview"));
  await waitFor(() => expect(preview).toHaveBeenCalledWith(expect.objectContaining({
    groups: [group], windows: { [flag]: true },
  })));
  view.unmount();
  render(form({ ...dc, collection_policy: { ...agent.collection_policy!, [flag]: true } }));
  fireEvent.click(checkbox(`agents.auditPlan.${group}`));
  fireEvent.click(checkbox("agents.auditPlan.manage_windows_audit"));
  fireEvent.click(screen.getByRole("checkbox", { name: t("agents.auditPlan.revokeSetting",
    { name: t(`agents.auditPlan.${flag}`) }) }));
  fireEvent.click(button("agents.auditPlan.preview"));
  await waitFor(() => expect(preview).toHaveBeenLastCalledWith(expect.objectContaining({
    groups: [group], windows: { [flag]: false },
  })));
});

it("shows a template write failure and clears it after successful readback", () => {
  const name = "certificate_templates_sacl";
  const form = (enabled: boolean) => <AgentAuditPlanControls agent={{ ...agent, windows_audit: {
    ...agent.windows_audit, dc_settings: [enabled ? { name, state: "ok", enabled } :
      { name, state: "access_denied", enabled: null, step: "SACL write", hresult: -2147024891 }],
  } }} options={[]} canManage timeZone="UTC" onSaved={vi.fn()}/>;
  const view = render(form(false));
  const error = t("agents.templates.write", { code: "0x80070005" });
  expect(screen.getByText(error)).toBeTruthy();
  view.rerender(form(true));
  expect(screen.queryByText(error)).toBeNull();
  expect(screen.getByText(t("agents.auditPlan.ok"))).toBeTruthy();
});

function channelConsent(channels: string) {
  return screen.getByRole("checkbox", { name: `${t("agents.auditPlan.audit_event_channels")} · ${channels}` });
}
const managedOptions: AgentAuditPlanOption[] = [
  { group: "directory_changes", managed_event_channels: [] },
  { group: "scheduled_tasks", managed_event_channels: ["Microsoft-Windows-TaskScheduler/Operational"] },
  { group: "powershell", managed_event_channels: ["Microsoft-Windows-PowerShell/Operational"] },
  { group: "replication", managed_event_channels: ["Directory Service"] },
  { group: "dns", managed_event_channels: ["DNS Server"] },
  { group: "dfsr", managed_event_channels: ["DFS Replication"] },
];

function checkbox(name: MessageKey) { return screen.getByRole("checkbox", { name: t(name) }); }
function button(name: MessageKey) { return screen.getByRole("button", { name: t(name) }); }

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

it("keeps each firewall stream explicit, blocks a disabled GPO-owned channel and offers no OS write", async () => {
  const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue({ ...plan,
    collection: { allow_event_ids_before: [4624], allow_event_ids_after: [4624, 5157],
      channels: [{ name: "Security", before: true, after: true, event_ids_before: [4624], event_ids_after: [4624, 5157] }] },
  });
  const options = ["firewall_policy", "firewall_blocks", "firewall_operational"].map(group => ({ group, managed_event_channels: [] }));
  const compatible: AgentItem = { ...agent, dc_optional_logs: true, dc_firewall_audit_v1: true,
    windows_audit: { ...agent.windows_audit, dc_settings: [{ name: dcFirewallChannel, state: "managed_by_gpo", enabled: false }] } };
  function form(value: AgentItem, canManage: boolean) {
    return <AgentAuditPlanControls agent={value} options={options} canManage={canManage} timeZone="UTC" onSaved={vi.fn()}/>;
  }
  const { rerender } = render(form(agent, true));
  expect(checkbox("agents.auditPlan.firewall_blocks")).toHaveProperty("disabled", true);
  rerender(form(compatible, true));
  const operational = checkbox("agents.auditPlan.firewall_operational");
  expect(operational).toHaveProperty("disabled", true);
  expect(within(operational.closest<HTMLElement>(".sli-agent-audit-task-option")!).getByText(t("agents.auditPlan.managed_by_gpo"))).toBeTruthy();
  fireEvent.click(checkbox("agents.auditPlan.firewall_blocks"));
  expect(checkbox("agents.auditPlan.firewall_policy")).toHaveProperty("checked", false);
  expect(screen.queryByRole("checkbox", { name: t("agents.auditPlan.manage_windows_audit") })).toBeNull();
  fireEvent.click(button("agents.auditPlan.preview"));
  await waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7, groups: ["firewall_blocks"], windows: null,
  }));
  expect(await screen.findByText("4624, 5157")).toBeTruthy();
  rerender(form(compatible, false));
  expect(screen.queryByRole("button", { name: t("agents.auditPlan.apply") })).toBeNull();
});

describe("DC audit plans", () => {
  it("previews exact code and channel changes and sends the approved plan without an OS write", async () => {
    const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(plan);
    const apply = vi.spyOn(api, "applyAgentAuditPlan").mockResolvedValue({ policy_revision: 8, status: "saved" });
    const onSaved = vi.fn().mockResolvedValue(undefined);
    render(<AgentAuditPlanControls agent={agent} canManage timeZone="UTC" onSaved={onSaved}/>);
    expect(button("agents.auditPlan.preview")).toHaveProperty("disabled", true);
    fireEvent.click(checkbox("agents.auditPlan.powershell"));
    fireEvent.click(button("agents.auditPlan.preview"));
    const input = { agent_id: agent.id, expected_revision: 7, groups: ["powershell"], windows: null };
    await waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith(input));
    const confirm = await screen.findByRole("button", { name: t("agents.auditPlan.apply") });
    expect(apply).not.toHaveBeenCalled();
    expect(screen.getByText("4104")).toBeTruthy();
    expect(screen.getByText(t("agents.auditPlan.collectionOnly"))).toBeTruthy();
    expect(screen.getAllByText(t("agents.auditPlan.managed_by_gpo")).length).toBeGreaterThan(0);
    fireEvent.click(confirm);
    await waitFor(() => expect(apply).toHaveBeenCalledExactlyOnceWith({ ...input, plan_sha256: plan.plan_sha256 }));
    expect(await screen.findByText(t("agents.auditPlan.pending", { revision: 8 }))).toBeTruthy();
    expect(onSaved).toHaveBeenCalledOnce();
  });

  it("masks a previous GPO status in the preview when the check-in expires", async () => {
    vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(plan);
    const form = (reportCurrent: boolean) => <AgentAuditPlanControls agent={{ ...agent, audit_plan_ready: reportCurrent }}
      canManage timeZone="UTC" onSaved={vi.fn()}/>;
    const { rerender } = render(form(true));
    fireEvent.click(checkbox("agents.auditPlan.powershell"));
    fireEvent.click(button("agents.auditPlan.preview"));
    await screen.findByRole("button", { name: t("agents.auditPlan.apply") });
    expect(screen.getAllByText(t("agents.auditPlan.managed_by_gpo")).length).toBeGreaterThan(0);
    rerender(form(false));
    expect(button("agents.auditPlan.apply")).toHaveProperty("disabled", true);
    expect(screen.getByText(t("agents.auditPlan.stale"))).toBeTruthy();
    expect(screen.queryByText(t("agents.auditPlan.managed_by_gpo"))).toBeNull();
    expect(screen.getAllByText(t("agents.auditPlan.unknown")).length).toBeGreaterThan(0);
  });

  it("keeps operating-system changes, script text and event log consent separate and invalidates an old preview", async () => {
    const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(plan);
    render(<AgentAuditPlanControls agent={agent} options={managedOptions} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    fireEvent.click(checkbox("agents.auditPlan.powershell"));
    fireEvent.click(checkbox("agents.auditPlan.manage_windows_audit"));
    expect(channelConsent("Microsoft-Windows-PowerShell/Operational")).toHaveProperty("checked", false);
    expect(screen.queryByRole("checkbox", { name: t("agents.auditPlan.manage_domain_root_sacl") })).toBeNull();
    fireEvent.click(checkbox("agents.auditPlan.audit_powershell_script_block"));
    fireEvent.click(button("agents.auditPlan.preview"));
    await waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith({
      agent_id: agent.id, expected_revision: 7, groups: ["powershell"], windows: { audit_powershell_script_block: true },
    }));
    await screen.findByRole("button", { name: t("agents.auditPlan.apply") });
    fireEvent.click(button("agents.auditPlan.editPlan"));
    fireEvent.click(channelConsent("Microsoft-Windows-PowerShell/Operational"));
    expect(screen.queryByRole("button", { name: t("agents.auditPlan.apply") })).toBeNull();
  });

  it("lists only the selected managed channels alongside Security-only directory changes", () => {
    render(<AgentAuditPlanControls agent={agent} options={managedOptions} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    fireEvent.click(checkbox("agents.auditPlan.directory_changes"));
    fireEvent.click(checkbox("agents.auditPlan.manage_windows_audit"));
    expect(screen.queryByRole("checkbox", { name: name => name.startsWith(t("agents.auditPlan.audit_event_channels")) })).toBeNull();
    fireEvent.click(checkbox("agents.auditPlan.replication"));
    fireEvent.click(checkbox("agents.auditPlan.dfsr"));
    expect(channelConsent("Directory Service, DFS Replication")).toBeTruthy();
  });

  it.each([["scheduled_tasks", "Microsoft-Windows-TaskScheduler/Operational"], ["replication", "Directory Service"], ["dns", "DNS Server"], ["dfsr", "DFS Replication"]] as const)(
    "uses the server's channel write options for %s with a separate consent", async (group, channel) => {
      const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(plan);
      render(<AgentAuditPlanControls agent={agent} options={managedOptions} canManage timeZone="UTC" onSaved={vi.fn()}/>);
      fireEvent.click(checkbox(`agents.auditPlan.${group}`));
      const why = screen.getByLabelText(t("agents.auditWhy.forTask", { task: t(`agents.auditPlan.${group}`) }));
      expect(why.parentElement?.textContent).toContain(t(`agents.auditWhy.group.${group}`));
      fireEvent.click(checkbox("agents.auditPlan.manage_windows_audit"));
      const consent = channelConsent(channel);
      expect(consent).toHaveProperty("checked", false);
      expect(screen.getByText(t("agents.auditWhy.manageChannels", { channels: channel }))).toBeTruthy();
      fireEvent.click(consent);
      fireEvent.click(button("agents.auditPlan.preview"));
      await waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith({
        agent_id: agent.id, expected_revision: 7, groups: [group], windows: { audit_event_channels: true },
      }));
    });

  it("keeps read-only access and an unsupported agent from applying a plan", async () => {
    const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue({ ...plan, can_apply: false, requires_agent_update: true });
    const { rerender } = render(<AgentAuditPlanControls agent={agent} canManage={false} timeZone="UTC" onSaved={vi.fn()}/>);
    expect(screen.queryByRole("button", { name: t("agents.auditPlan.preview") })).toBeNull();
    rerender(<AgentAuditPlanControls agent={{ ...agent, windows_audit: undefined }} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    expect(screen.getByText(t("agents.auditPlan.upgrade"))).toBeTruthy();
    fireEvent.click(checkbox("agents.auditPlan.powershell"));
    fireEvent.click(button("agents.auditPlan.preview"));
    expect(await screen.findByRole("button", { name: t("agents.auditPlan.apply") })).toHaveProperty("disabled", true);
    expect(preview).toHaveBeenCalledOnce();
  });

  it("explicitly revokes consent for a selected Windows log that the agent was allowed to enable", async () => {
    const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(plan);
    const approved = { ...agent, collection_policy: { ...agent.collection_policy!,
      dc_audit_managed_event_channels: ["DNS Server", "DFS Replication"] } };
    render(<AgentAuditPlanControls agent={approved} options={managedOptions} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    fireEvent.click(checkbox("agents.auditPlan.dns"));
    fireEvent.click(checkbox("agents.auditPlan.manage_windows_audit"));
    fireEvent.click(checkbox("agents.auditWhy.revokeChannels"));
    expect(channelConsent("DNS Server")).toHaveProperty("disabled", true);
    expect(screen.getByText(t("agents.auditWhy.revokeChannelsHelp", { channels: "DNS Server" }))).toBeTruthy();
    fireEvent.click(button("agents.auditPlan.preview"));
    await waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith({
      agent_id: agent.id, expected_revision: 7, groups: ["dns"], windows: { audit_event_channels: false },
    }));
  });
});

const optional: AgentAuditPlanOption[] = [
  { group: "dc_laps", managed_event_channels: ["Microsoft-Windows-LAPS/Operational"] },
  { group: "dns_records", managed_event_channels: ["Microsoft-Windows-DNSServer/Audit"] },
];

it.each([
  ["dc_laps", "Microsoft-Windows-LAPS/Operational"],
  ["dns_records", "Microsoft-Windows-DNSServer/Audit"],
  ["ntlm_dc", "Microsoft-Windows-NTLM/Operational"],
] as const)("names the optional Windows log for %s", (group, channel) => {
  const upgraded: AgentItem = { ...agent, dc_optional_logs: true, dc_ntlm_v1: true, windows_audit: {
    ...agent.windows_audit, dc_settings: [{ name: channel, state: "ok", enabled: true }],
  } };
  render(<AgentAuditPlanControls agent={upgraded} options={[{ group, managed_event_channels: [channel] }]}
    canManage timeZone="UTC" onSaved={vi.fn()}/>);
  fireEvent.click(checkbox(`agents.auditPlan.${group}`));
  fireEvent.click(checkbox("agents.auditPlan.manage_windows_audit"));
  expect(channelConsent(channel)).toHaveProperty("checked", false);
});

it("does not offer an optional channel to an earlier agent", () => {
  render(<AgentAuditPlanControls agent={agent} options={optional} canManage timeZone="UTC" onSaved={vi.fn()}/>);
  expect(checkbox("agents.auditPlan.dc_laps")).toHaveProperty("disabled", true);
  expect(checkbox("agents.auditPlan.dns_records")).toHaveProperty("disabled", true);
  expect(button("agents.auditPlan.preview")).toHaveProperty("disabled", true);
});

it("keeps the second log off and Windows writes opt-in when a role log is missing", async () => {
  const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(plan);
  const upgraded: AgentItem = { ...agent, dc_optional_logs: true, windows_audit: {
    policy_revision: 7, reported_at: "2026-12-13T10:00:00Z", management_state: "disabled",
    command_line_enabled: null, families: {}, dc_audit_support: "v1",
    dc_settings: [
      { name: "Microsoft-Windows-LAPS/Operational", state: "ok", enabled: true },
      { name: "Microsoft-Windows-DNSServer/Audit", state: "unavailable", enabled: null },
    ],
  } };
  render(<AgentAuditPlanControls agent={upgraded} options={optional} canManage timeZone="UTC" onSaved={vi.fn()}/>);
  expect(checkbox("agents.auditPlan.dc_laps")).toHaveProperty("checked", false);
  expect(checkbox("agents.auditPlan.dns_records")).toHaveProperty("disabled", true);
  expect(screen.getByText(t("agents.auditPlan.optionalUnavailable"))).toBeTruthy();
  fireEvent.click(checkbox("agents.auditPlan.dc_laps"));
  expect(checkbox("agents.auditPlan.manage_windows_audit")).toHaveProperty("checked", false);
  fireEvent.click(button("agents.auditPlan.preview"));
  await waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7, groups: ["dc_laps"], windows: null,
  }));
});

it("can revoke an approved log even after the Windows role disappears", async () => {
  const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(plan);
  const approved = { ...agent, dc_optional_logs: true, collection_policy: { ...agent.collection_policy!,
    dc_audit_managed_event_channels: ["Microsoft-Windows-DNSServer/Audit"] } };
  render(<AgentAuditPlanControls agent={approved} options={optional} canManage timeZone="UTC" onSaved={vi.fn()}/>);
  fireEvent.click(checkbox("agents.auditPlan.dns_records"));
  fireEvent.click(checkbox("agents.auditPlan.manage_windows_audit"));
  fireEvent.click(checkbox("agents.auditWhy.revokeChannels"));
  fireEvent.click(button("agents.auditPlan.preview"));
  await waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7, groups: ["dns_records"], windows: { audit_event_channels: false },
  }));
});

it("requires the NTLM-specific check-in and leaves OS consent off on the first preview", async () => {
  const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(plan);
  const log = "Microsoft-Windows-NTLM/Operational";
  const options = [{ group: "ntlm_dc", managed_event_channels: [log] }];
  const previous: AgentItem = { ...agent, dc_optional_logs: true, windows_audit: {
    policy_revision: 7, reported_at: "2026-12-13T10:00:00Z", management_state: "disabled",
    command_line_enabled: null, families: {}, dc_audit_support: "v1",
    dc_settings: [{ name: log, state: "ok", enabled: true }],
  } };
  const form = (value: AgentItem) => <AgentAuditPlanControls agent={value} options={options} canManage timeZone="UTC" onSaved={vi.fn()}/>;
  const { rerender } = render(form(previous));
  expect(checkbox("agents.auditPlan.ntlm_dc")).toHaveProperty("disabled", true);
  rerender(form({ ...previous, dc_ntlm_v1: true }));
  fireEvent.click(checkbox("agents.auditPlan.ntlm_dc"));
  expect(checkbox("agents.auditPlan.manage_windows_audit")).toHaveProperty("checked", false);
  fireEvent.click(button("agents.auditPlan.preview"));
  await waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7, groups: ["ntlm_dc"], windows: null,
  }));
});

const protocolOptions = ["authentication_policies", "smb_server_audit", "dpapi_activity"].map(group => ({ group, managed_event_channels: [] }));
const authLog = "Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController";
const smbLog = "Microsoft-Windows-SMBServer/Audit";

it("confirms a legacy role explicitly without sending a policy, then waits for new evidence", async () => {
  const save = vi.spyOn(api, "agentAction").mockResolvedValue({ status: "pending" });
  const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(plan);
  const onSaved = vi.fn().mockResolvedValue(undefined);
  const legacy: AgentItem = { ...agent, machine_role: null, windows_product_type: "LanmanNT", server_id: 23,
    dc_optional_logs: true, dc_ntlm_v1: true, dc_dpapi_audit_v1: false, dc_role_confirmation: "available",
    update: { status: "updated", version: "26.0.535", reason: null } };
  const form = (value: AgentItem, canManage = true) => <AgentAuditPlanControls agent={value} options={protocolOptions}
    canManage={canManage} timeZone="UTC" onSaved={onSaved}/>;
  const { rerender } = render(form(legacy, false));
  expect(screen.queryByRole("button", { name: t("agents.auditPlan.confirmRole") })).toBeNull();
  rerender(form(legacy));
  expect(screen.queryByText(t("agents.auditPlan.optionalUpgrade"))).toBeNull();
  expect(screen.getAllByText(t("agents.auditPlan.dcRoleRequired"))).toHaveLength(3);
  expect(checkbox("agents.auditPlan.authentication_policies")).toHaveProperty("disabled", true);
  expect(checkbox("agents.auditPlan.smb_server_audit")).toHaveProperty("disabled", true);
  expect(checkbox("agents.auditPlan.dpapi_activity")).toHaveProperty("disabled", true);
  expect(save).not.toHaveBeenCalled();
  fireEvent.click(button("agents.auditPlan.confirmRole"));
  await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
  expect(save).toHaveBeenCalledExactlyOnceWith("role", { agent_id: agent.id, expected_revision: 7, expected_server_id: 23, confirm_dc_role: true });
  expect(preview).not.toHaveBeenCalled();
  const pending: AgentItem = { ...legacy, machine_role: "domain_controller", dc_role_confirmation: "pending", dc_auth_smb_v1: true,
    dc_auth_smb_manage_v1: true, dc_dpapi_audit_v1: true, windows_audit: { ...agent.windows_audit, dc_settings: [
      { name: authLog, state: "ok", enabled: true }, { name: smbLog, state: "managed_by_gpo", enabled: false }] } };
  rerender(form(pending));
  expect(checkbox("agents.auditPlan.authentication_policies")).toHaveProperty("disabled", true);
  expect(checkbox("agents.auditPlan.dpapi_activity")).toHaveProperty("disabled", true);
  rerender(form({ ...pending, dc_role_confirmation: undefined }));
  expect(checkbox("agents.auditPlan.authentication_policies")).toHaveProperty("disabled", false);
  expect(checkbox("agents.auditPlan.dpapi_activity")).toHaveProperty("disabled", false);
  expect(checkbox("agents.auditPlan.smb_server_audit")).toHaveProperty("disabled", true);
  expect(screen.getByText(t("agents.auditPlan.logGpo"))).toBeTruthy();
});

it.each(["check_required", "verify_source", "review_windows", "review_firewall", "review_collection", "review_spn"] as const)(
  "keeps confirmation unavailable for %s", (issue) => {
    render(<AgentAuditPlanControls agent={{ ...agent, machine_role: null, dc_role_confirmation: issue, server_id: 23 }}
      options={protocolOptions} canManage timeZone="UTC" onSaved={vi.fn()}/>);
    expect(screen.queryByRole("button", { name: t("agents.auditPlan.confirmRole") })).toBeNull();
    expect(checkbox("agents.auditPlan.authentication_policies")).toHaveProperty("disabled", true);
  });

it("allows an explicit consent after restoration and blocks a stale preview on capability loss", async () => {
  const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(plan);
  const current: AgentItem = { ...agent, dc_optional_logs: true, dc_auth_smb_v1: true, dc_auth_smb_manage_v1: true,
    windows_audit: { ...agent.windows_audit, dc_settings: [
      { name: authLog, state: "restored", enabled: false }, { name: smbLog, state: "unknown", enabled: false }] } };
  const form = (value: AgentItem) => <AgentAuditPlanControls agent={value} options={protocolOptions}
    canManage timeZone="UTC" onSaved={vi.fn()}/>;
  const { rerender } = render(form(current));
  expect(checkbox("agents.auditPlan.smb_server_audit")).toHaveProperty("disabled", true);
  expect(screen.queryByText(/отдельно разрешите включение журнала|enable the log separately/i)).toBeNull();
  expect(screen.queryByText(/дают свидетельства|provide evidence in the journal/i)).toBeNull();
  fireEvent.click(checkbox("agents.auditPlan.authentication_policies"));
  fireEvent.click(checkbox("agents.auditPlan.manage_windows_audit"));
  fireEvent.click(checkbox("agents.auditPlan.audit_dc_auth_policy_channel"));
  fireEvent.click(button("agents.auditPlan.preview"));
  await waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7, groups: ["authentication_policies"], windows: { audit_dc_auth_policy_channel: true },
  }));
  rerender(form({ ...current, dc_auth_smb_manage_v1: false }));
  expect(button("agents.auditPlan.apply")).toHaveProperty("disabled", true);
  expect(screen.getByText(t("agents.auditPlan.stale"))).toBeTruthy();
});

it("offers authenticated read-only DC logs only when their Windows channel is enabled", async () => {
  const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(plan);
  const auth = "Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController";
  const smb = "Microsoft-Windows-SMBServer/Audit";
  const options = [{ group: "authentication_policies", managed_event_channels: [] },
    { group: "smb_server_audit", managed_event_channels: [] }];
  const current: AgentItem = { ...agent, dc_optional_logs: true, windows_audit: {
    policy_revision: 7, reported_at: "2026-12-13T10:00:00Z", management_state: "disabled",
    command_line_enabled: null, families: {}, dc_audit_support: "v1",
    dc_settings: [{ name: auth, state: "ok", enabled: true }, { name: smb, state: "missing", enabled: false }],
  } };
  const form = (value: AgentItem, canManage = true) => <AgentAuditPlanControls agent={value}
    options={options} canManage={canManage} timeZone="UTC" onSaved={vi.fn()}/>;
  const { rerender } = render(form(current));
  expect(checkbox("agents.auditPlan.authentication_policies")).toHaveProperty("disabled", true);
  const compatible = { ...current, dc_auth_smb_v1: true };
  rerender(form(compatible));
  expect(checkbox("agents.auditPlan.smb_server_audit")).toHaveProperty("disabled", true);
  expect(screen.getByText(t("agents.auditPlan.readOnlyLogDisabled"))).toBeTruthy();
  fireEvent.click(checkbox("agents.auditPlan.authentication_policies"));
  expect(screen.queryByRole("checkbox", { name: t("agents.auditPlan.manage_windows_audit") })).toBeNull();
  fireEvent.click(button("agents.auditPlan.preview"));
  await waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7, groups: ["authentication_policies"], windows: null,
  }));
  rerender(form(compatible, false));
  expect(screen.queryByRole("checkbox", { name: t("agents.auditPlan.authentication_policies") })).toBeNull();
});

it("requires both NTLM audit settings to be manageable and previews one separate consent", async () => {
  const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(plan);
  const channel = "Microsoft-Windows-NTLM/Operational";
  const form = (state: "missing" | "managed_by_gpo") => <AgentAuditPlanControls agent={{ ...agent,
    dc_optional_logs: true, dc_ntlm_v1: true, dc_auth_smb_v1: true, dc_auth_smb_manage_v1: true,
    windows_audit: { ...agent.windows_audit, dc_settings: [
      { name: channel, state: "ok", enabled: true },
      { name: "ntlm_domain_audit", state: "missing", enabled: false },
      { name: "ntlm_incoming_audit", state, enabled: false },
    ] } }} options={[{ group: "ntlm_dc", managed_event_channels: [channel] }]}
    canManage timeZone="UTC" onSaved={vi.fn()}/>;
  const { rerender } = render(form("managed_by_gpo"));
  fireEvent.click(checkbox("agents.auditPlan.ntlm_dc"));
  fireEvent.click(checkbox("agents.auditPlan.manage_windows_audit"));
  expect(checkbox("agents.auditPlan.audit_dc_ntlm_traffic")).toHaveProperty("disabled", true);
  rerender(form("missing"));
  fireEvent.click(checkbox("agents.auditPlan.audit_dc_ntlm_traffic"));
  fireEvent.click(button("agents.auditPlan.preview"));
  await waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7, groups: ["ntlm_dc"], windows: { audit_dc_ntlm_traffic: true },
  }));
});

it("previews each protocol audit consent separately and blocks a Windows-owned signing setting", async () => {
  const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(plan);
  const channel = "Microsoft-Windows-SMBServer/Audit";
  const compatible: AgentItem = { ...agent, dc_optional_logs: true, dc_auth_smb_v1: true, dc_auth_smb_manage_v1: true,
    windows_audit: { ...agent.windows_audit, dc_settings: [
      { name: channel, state: "missing", enabled: false },
      { name: "smb1_access_audit", state: "missing", enabled: false },
      { name: "smb_signing_audit", state: "managed_by_gpo", enabled: false },
      { name: "smb_spn_audit", state: "unavailable", enabled: null },
    ] } };
  render(<AgentAuditPlanControls agent={compatible} options={[{ group: "smb_server_audit", managed_event_channels: [] }]}
    canManage timeZone="UTC" onSaved={vi.fn()}/>);
  fireEvent.click(checkbox("agents.auditPlan.smb_server_audit"));
  fireEvent.click(checkbox("agents.auditPlan.manage_windows_audit"));
  expect(checkbox("agents.auditPlan.audit_dc_smb_signing")).toHaveProperty("disabled", true);
  expect(checkbox("agents.auditPlan.audit_dc_smb1_access")).toHaveProperty("checked", false);
  expect(screen.getByText(t("agents.auditPlan.smbSpnReadOnly"))).toBeTruthy();
  fireEvent.click(checkbox("agents.auditPlan.audit_dc_smb_channel"));
  fireEvent.click(button("agents.auditPlan.preview"));
  await waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7, groups: ["smb_server_audit"], windows: { audit_dc_smb_channel: true },
  }));
});

it("adds DPAPI collection separately from permission to change system auditing", async () => {
  const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(plan);
  render(<AgentAuditPlanControls agent={agent} options={[{ group: "dpapi_activity", managed_event_channels: [] }]}
    canManage timeZone="UTC" onSaved={vi.fn()}/>);
  fireEvent.click(checkbox("agents.auditPlan.dpapi_activity"));
  expect(checkbox("agents.auditPlan.manage_windows_audit")).toHaveProperty("checked", false);
  fireEvent.click(button("agents.auditPlan.preview"));
  await waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7, groups: ["dpapi_activity"], windows: null,
  }));
});

it("keeps boot collection independent from Windows policy and blocks old agents", async () => {
  const preview = vi.spyOn(api, "previewAgentAuditPlan").mockResolvedValue(plan);
  const options = [{ group: "boot_configuration", managed_event_channels: [] }];
  const renderPlan = (compatible: boolean) => <AgentAuditPlanControls agent={{ ...agent, host_integrity_audit_v1: compatible }}
    options={options} canManage timeZone="UTC" onSaved={vi.fn()}/>;
  const view = render(renderPlan(false));
  expect(checkbox("agents.auditPlan.boot_configuration")).toHaveProperty("disabled", true);
  view.rerender(renderPlan(true));
  fireEvent.click(checkbox("agents.auditPlan.boot_configuration"));
  expect(screen.queryByRole("checkbox", { name: t("agents.auditPlan.manage_windows_audit") })).toBeNull();
  fireEvent.click(button("agents.auditPlan.preview"));
  await waitFor(() => expect(preview).toHaveBeenCalledExactlyOnceWith({
    agent_id: agent.id, expected_revision: 7, groups: ["boot_configuration"], windows: null,
  }));
});

it("preselects audit work without approving sensitive changes or submitting the form", () => {
  const preview = vi.spyOn(api, "previewAgentAuditPlan");
  const save = vi.spyOn(api, "applyAgentAuditPlan");
  const options = ["adws_connections", "dpapi_backup_key_sacl", "powershell", "directory_changes", "processes", "logons"]
    .map(group => ({ group, managed_event_channels: group === "processes" ? ["Microsoft-Windows-PrintService/Admin"] : [] }));
  render(<AgentAuditPlanControls agent={{ ...agent, dc_adws_v1: true, dc_dpapi_backup_key_v1: true }}
    enable="audit_adws_connections,audit_dpapi_backup_key_sacl,audit_powershell_script_block,audit_replication_rights_sacl,audit_event_channels,logons,unknown"
    options={options} canManage timeZone="UTC" onSaved={vi.fn()}/>);
  for (const key of ["adws_connections", "dpapi_backup_key_sacl", "powershell", "directory_changes", "processes",
    "audit_powershell_script_block", "audit_replication_rights_sacl"]) {
    expect(checkbox(`agents.auditPlan.${key}` as MessageKey)).toHaveProperty("checked", true);
  }
  expect(screen.getByRole("checkbox", { name: /PrintService/ })).toHaveProperty("checked", true);
  expect(checkbox("agents.auditPlan.logons")).toHaveProperty("checked", false);
  expect(checkbox("agents.auditPlan.audit_dpapi_backup_key_sacl")).toHaveProperty("checked", false);
  expect(checkbox("agents.auditPlan.audit_adws_connections")).toHaveProperty("checked", false);
  expect(button("agents.auditPlan.preview")).toHaveProperty("disabled", true);
  fireEvent.click(checkbox("agents.auditPlan.audit_adws_connections"));
  expect(button("agents.auditPlan.preview")).toHaveProperty("disabled", false);
  expect(preview).not.toHaveBeenCalled();
  expect(save).not.toHaveBeenCalled();
});

it("labels only fresh, unnamed, unmet subcategories as enabled through policy", () => {
  const form = (fresh: boolean) => <AgentAuditPlanControls agent={{ ...agent, audit_plan_ready: fresh,
    audit_plan_tasks: [{ group: "processes", state: "managed_by_gpo", checks: [
      { name: "process_creation", state: "managed_by_gpo", confirmed: false, policy_name: null },
      { name: "process_termination", state: "managed_by_gpo", confirmed: false, policy_name: "Example policy" },
      { name: "other_policy_change", state: "managed_by_gpo", confirmed: true },
      { name: "domain_root_sacl", state: "managed_by_gpo", confirmed: false },
      { name: "process_command_line", state: "managed_by_gpo", confirmed: false },
    ] }] }} canManage timeZone="UTC" onSaved={vi.fn()}/>;
  const { container, rerender } = render(form(true));
  const rows = () => Array.from(container.querySelectorAll(".sli-agent-audit-task-results > li"), li => li.textContent);
  expect(rows()[0]).toContain(t("agents.auditPlan.enableThroughGpo"));
  expect(rows()[1]).toContain("Example policy");
  for (const row of rows().slice(1)) expect(row).toContain(t("agents.auditPlan.managed_by_gpo"));
  rerender(form(false));
  expect(container.textContent).not.toContain(t("agents.auditPlan.enableThroughGpo"));
  expect(container.textContent).not.toContain("Example policy");
});
