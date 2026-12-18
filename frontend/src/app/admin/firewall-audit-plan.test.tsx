// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { api, ApiResponseError, type AgentItem } from "../../api/client";
import type { FirewallAuditPlan } from "../../api/agent-audit-types";
import { t } from "../../i18n";
import { FirewallAuditPlanControls } from "./firewall-audit-plan";

const agent: AgentItem = {
  id: "00000000-0000-4000-8000-000000000001", host_id: "00000000-0000-4000-8000-000000000002", status: "active",
  last_seen: null, policy_revision: 7, applied_policy_revision: 7, rights_probe: {}, certificates: [], assigned_modules: [],
};
const group = "firewall_blocks";
const setting = "filtering_platform_connection";
const inspection: FirewallAuditPlan = {
  agent_id: agent.id, expected_revision: agent.policy_revision, added_event_ids: [], removed_event_ids: [],
  plan_sha256: "a".repeat(64), can_apply: false, blocking_reason: null, workstation: true,
  current_groups: [{ name: group, event_ids: [5157], selected_ids: [], selected: false }], active_settings: [],
  checks: [{ name: setting, current_mask: 1, target_mask: 2, state: "missing", owned: false }],
  observed_at: "2026-12-14T00:30:00Z", settings_restored: true, safe_to_downgrade: true,
  older_collection_suspended: false, older_collection_suspended_after: false, restore_required: false,
  can_restore: false, event_ids_after: [], settings_after: [],
};

function open(plan: FirewallAuditPlan, preview: Partial<FirewallAuditPlan>, selected = agent) {
  const prepare = vi.spyOn(api, "previewFirewallAuditPlan").mockImplementation(async input =>
    input.action === "inspect" ? plan : { ...plan, can_apply: true, plan_sha256: "b".repeat(64), ...preview });
  const apply = vi.spyOn(api, "applyFirewallAuditPlan").mockResolvedValue({ policy_revision: 8 });
  const saved = vi.fn().mockResolvedValue(undefined);
  render(<QueryClientProvider client={new QueryClient()}><FirewallAuditPlanControls sessionKey="viewer-a" agent={selected}
    timeZone="UTC" onSaved={saved}/></QueryClientProvider>);
  return { prepare, apply, saved };
}

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

it("keeps collection and Windows consent independent and previews the union of audit flags", async () => {
  const { prepare, apply, saved } = open(inspection, { settings_after: [setting] });
  const checkbox = await screen.findByRole<HTMLInputElement>("checkbox", { name: t("agents.auditSubcategory.filtering_platform_connection") });
  expect(checkbox.checked).toBe(false);
  const row = checkbox.closest("div")!.textContent;
  expect(row).toContain(t("agents.firewallAudit.currentMask", { mask: t("agents.workstationAudit.success") })
    + " · " + t("agents.auditNeeded") + " " + t("agents.workstationAudit.failure"));
  expect(row).not.toMatch(/[{}]/);
  expect(screen.getByRole<HTMLInputElement>("checkbox", { name: t("agents.auditPlan.firewall_blocks") }).checked).toBe(false);
  fireEvent.click(checkbox);
  fireEvent.click(screen.getByRole("button", { name: t("agents.firewallAudit.previewWindows") }));
  const confirm = await screen.findByRole("button", { name: t("agents.firewallAudit.confirmWindows") });
  expect(prepare).toHaveBeenLastCalledWith({ agent_id: agent.id, expected_revision: 7, action: "manage", groups: [setting] });
  expect(screen.getByRole("listitem").textContent).toContain(t("agents.firewallAudit.successAndFailure"));
  expect(apply).not.toHaveBeenCalled();
  fireEvent.click(confirm);
  await waitFor(() => expect(saved).toHaveBeenCalledOnce());
  expect(apply).toHaveBeenCalledWith({ agent_id: agent.id, expected_revision: 7, action: "manage", groups: [setting], plan_sha256: "b".repeat(64) });
  expect(screen.getByText(t("agents.firewallAudit.waitForResult"))).toBeTruthy();
});

it("requires a new preview after a stale collection plan", async () => {
  const { prepare, apply } = open(inspection, { event_ids_after: [5157], older_collection_suspended_after: true });
  apply.mockRejectedValueOnce(new ApiResponseError(409, "agent_audit_plan_changed"));
  fireEvent.click(await screen.findByRole("checkbox", { name: t("agents.auditPlan.firewall_blocks") }));
  fireEvent.click(screen.getByRole("button", { name: t("agents.firewallAudit.previewCollection") }));
  const confirm = await screen.findByRole("button", { name: t("agents.firewallAudit.confirmCollection") });
  expect(prepare).toHaveBeenLastCalledWith({ agent_id: agent.id, expected_revision: 7, action: "collect", groups: [group] });
  expect(screen.getByText(t("agents.firewallAudit.olderCollection"))).toBeTruthy();
  expect(screen.getByText(t("agents.firewallAudit.idsAfter", { ids: "5157" }))).toBeTruthy();
  expect(apply).not.toHaveBeenCalled();
  fireEvent.click(confirm);
  await screen.findByText(t("agents.auditPlan.stale"));
  expect(screen.queryByRole("button", { name: t("agents.firewallAudit.confirmCollection") })).toBeNull();
  expect(apply).toHaveBeenCalledOnce();
});

it("reports incompatible MSI and never offers mutations without a verified capability", async () => {
  const { apply } = open({ ...inspection, blocking_reason: "agent_upgrade" }, {}, {
    ...agent, workstation_firewall_collection_suspended: true, firewall_audit_restore_incompatible: true,
  });
  await screen.findByText(t("agents.firewallAudit.upgrade"));
  expect(screen.getByText(t("agents.firewallAudit.collectionSuspended"))).toBeTruthy();
  expect(screen.getByText(t("agents.firewallAudit.restoreIncompatible"))).toBeTruthy();
  expect(screen.getAllByRole("checkbox").every(item => item.matches(":disabled"))).toBe(true);
  expect(apply).not.toHaveBeenCalled();
});

it("cannot confirm a blocked plan and discards the preview on back", async () => {
  const { apply } = open(inspection, { blocking_reason: "setting_blocked", can_apply: false });
  fireEvent.click(await screen.findByRole("checkbox", { name: t("agents.auditSubcategory.filtering_platform_connection") }));
  fireEvent.click(screen.getByRole("button", { name: t("agents.firewallAudit.previewWindows") }));
  await screen.findByText(t("agents.firewallAudit.settingBlocked"));
  expect(screen.getByRole<HTMLButtonElement>("button", { name: t("agents.firewallAudit.confirmWindows") }).disabled).toBe(true);
  fireEvent.click(screen.getByRole("button", { name: t("agents.firewallAudit.back") }));
  expect(screen.queryByText(t("agents.firewallAudit.settingBlocked"))).toBeNull();
  expect(apply).not.toHaveBeenCalled();
});

it("allows explicit revocation despite an unavailable collection scope", async () => {
  const { prepare, apply } = open({ ...inspection, blocking_reason: "scope_unavailable", active_settings: [setting],
    can_restore: true, restore_required: true, settings_restored: false, safe_to_downgrade: false }, { blocking_reason: null });
  fireEvent.click(await screen.findByRole("button", { name: t("agents.firewallAudit.previewRestore") }));
  const confirm = await screen.findByRole("button", { name: t("agents.firewallAudit.confirmRestore") });
  expect(prepare).toHaveBeenLastCalledWith({ agent_id: agent.id, expected_revision: 7, action: "restore", groups: [] });
  expect(apply).not.toHaveBeenCalled();
  fireEvent.click(confirm);
  await waitFor(() => expect(apply).toHaveBeenCalledWith({
    agent_id: agent.id, expected_revision: 7, action: "restore", groups: [], plan_sha256: "b".repeat(64),
  }));
});

it("keeps a partial subscription unless the operator explicitly expands it and shows both changes", async () => {
  const partial = { name: "firewall_policy", event_ids: [4954, 4957, 4958], selected_ids: [4954], selected: true };
  const { prepare, apply } = open({ ...inspection, current_groups: [partial, { ...inspection.current_groups[0], selected: true, selected_ids: [5157] }] },
    { event_ids_after: [4954, 4957, 4958], added_event_ids: [4957, 4958], removed_event_ids: [5157] });
  await screen.findByText(t("agents.firewallAudit.partial", { ids: "4954" }));
  const expand = screen.getByRole<HTMLInputElement>("checkbox", { name: t("agents.firewallAudit.expand") });
  expect(expand.checked).toBe(false);
  fireEvent.click(expand);
  fireEvent.click(screen.getByRole("checkbox", { name: t("agents.auditPlan.firewall_blocks") }));
  fireEvent.click(screen.getByRole("button", { name: t("agents.firewallAudit.previewCollection") }));
  await screen.findByText(t("agents.firewallAudit.added", { ids: "4957, 4958" }));
  expect(screen.getByText(t("agents.firewallAudit.removed", { ids: "5157" }))).toBeTruthy();
  expect(prepare).toHaveBeenLastCalledWith({ agent_id: agent.id, expected_revision: 7, action: "collect", groups: [partial.name],
    expand_groups: [partial.name] });
  expect(apply).not.toHaveBeenCalled();
});

it("discards a preview and cached result when the access session changes", async () => {
  const client = new QueryClient();
  const prepare = vi.spyOn(api, "previewFirewallAuditPlan").mockResolvedValueOnce(inspection)
    .mockResolvedValueOnce({ ...inspection, settings_after: [setting], can_apply: true })
    .mockResolvedValueOnce({ ...inspection, blocking_reason: "agent_upgrade" });
  const apply = vi.spyOn(api, "applyFirewallAuditPlan");
  const view = (sessionKey: string) => <QueryClientProvider client={client}><FirewallAuditPlanControls
    sessionKey={sessionKey} agent={agent} timeZone="UTC" onSaved={vi.fn()}/></QueryClientProvider>;
  const rendered = render(view("viewer-a"));
  fireEvent.click(await screen.findByRole("checkbox", { name: t("agents.auditSubcategory.filtering_platform_connection") }));
  fireEvent.click(screen.getByRole("button", { name: t("agents.firewallAudit.previewWindows") }));
  await screen.findByRole("button", { name: t("agents.firewallAudit.confirmWindows") });
  rendered.rerender(view("viewer-b"));
  expect(screen.queryByRole("button", { name: t("agents.firewallAudit.confirmWindows") })).toBeNull();
  await screen.findByText(t("agents.firewallAudit.upgrade"));
  expect(prepare).toHaveBeenCalledTimes(3);
  expect(apply).not.toHaveBeenCalled();
});

it("rejects a preview for a different agent revision", async () => {
  const { apply, saved } = open(inspection, { expected_revision: 8 });
  fireEvent.click(await screen.findByRole("checkbox", { name: t("agents.auditPlan.firewall_blocks") }));
  fireEvent.click(screen.getByRole("button", { name: t("agents.firewallAudit.previewCollection") }));
  await screen.findByText(t("agents.auditPlan.stale"));
  expect(screen.queryByRole("button", { name: t("agents.firewallAudit.confirmCollection") })).toBeNull();
  expect(saved).toHaveBeenCalledOnce();
  expect(apply).not.toHaveBeenCalled();
});
