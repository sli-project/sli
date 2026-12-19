// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { api, type AgentItem } from "../../api/client";
import type { WorkstationAuditPlan } from "../../api/agent-audit-types";
import { t } from "../../i18n";
import { WorkstationAuditPlanControls } from "./workstation-audit-plan";

const agent: AgentItem = {
  id: "00000000-0000-4000-8000-000000000001", host_id: "00000000-0000-4000-8000-000000000002", status: "active",
  last_seen: null, policy_revision: 7, applied_policy_revision: 7, rights_probe: {}, certificates: [], assigned_modules: [],
};

const initialPlan: WorkstationAuditPlan = {
  plan_sha256: "f".repeat(64), can_apply: false, blocking_reason: null, unavailable_groups: [],
  defender_event_ids: [5001, 5004, 5007, 5010, 5012],
  groups: [
    { group: "local_accounts", event_ids: [4720, 4722, 4725, 4726, 4781], unavailable: null, checks: [
      { name: "user_account_management", success: true, failure: false, actual_success: true, actual_failure: false, state: "ok", policy_name: null },
    ] },
    { group: "processes", event_ids: [4688], unavailable: null, checks: [
      { name: "process_creation", success: true, failure: false, actual_success: false, actual_failure: false, state: "managed_by_gpo", policy_name: "Synthetic policy" },
    ] },
    { group: "usb", event_ids: [6416], unavailable: "excluded_by_profile", checks: [] },
  ],
  active_groups: [], command_line: false, resulting_groups: [], resulting_command_line: false, command_line_enabled: false,
  powershell: { channel_enabled: true, script_block_logging_enabled: false }, powershell_unavailable: "not_admitted",
  observed_at: "2026-12-14T00:30:00Z",
};

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

it("explains excluded operations and sends Windows consent only after an applicable preview", async () => {
  const preview = vi.spyOn(api, "previewWorkstationAuditPlan").mockResolvedValueOnce(initialPlan).mockResolvedValue({
    ...initialPlan, can_apply: true, resulting_groups: ["processes"], resulting_command_line: true,
  });
  const apply = vi.spyOn(api, "applyWorkstationAuditPlan").mockResolvedValue({ status: "saved", policy_revision: 8 });
  const saved = vi.fn();
  render(<QueryClientProvider client={new QueryClient()}><WorkstationAuditPlanControls agent={agent} timeZone="UTC" onSaved={saved}/></QueryClientProvider>);

  await screen.findByText(t("agents.workstationAudit.powershellUnavailable"));
  expect(screen.getByRole("checkbox", { name: /4720.*4781/ }).parentElement?.parentElement?.textContent)
    .toContain(t("agents.auditSubcategory.user_account_management"));
  expect(screen.getByText(/Defender\/Operational.*5004.*5007/)).toBeTruthy();
  expect(screen.queryByRole("checkbox", { name: /5007/ })).toBeNull();
  expect(screen.getByText(t("agents.workstationAudit.excludedByProfile"))).toBeTruthy();
  expect(screen.getByRole<HTMLInputElement>("checkbox", { name: /6416/ }).disabled).toBe(true);
  expect(screen.queryByRole("checkbox", { name: t("agents.auditPlan.powershell_script_block") })).toBeNull();
  const commandLabel = t("agents.auditPlan.audit_process_command_line");
  expect(screen.queryByRole("checkbox", { name: commandLabel })).toBeNull();
  fireEvent.click(screen.getByRole("checkbox", { name: /4688/ }));
  const command = screen.getByRole<HTMLInputElement>("checkbox", { name: commandLabel });
  expect(command.checked).toBe(false);
  fireEvent.click(command);
  fireEvent.click(screen.getByRole("button", { name: t("agents.auditPlan.preview") }));
  const applyButton = await screen.findByRole("button", { name: t("agents.auditPlan.apply") });
  expect(screen.getByText(/Synthetic policy/)).toBeTruthy();
  expect(preview).toHaveBeenLastCalledWith({ agent_id: agent.id, expected_revision: 7, groups: ["processes"], command_line: true, restore: false });
  expect(apply).not.toHaveBeenCalled();
  fireEvent.click(applyButton);
  await waitFor(() => expect(apply).toHaveBeenCalledWith({ agent_id: agent.id, expected_revision: 7, groups: ["processes"], command_line: true,
    restore: false, plan_sha256: initialPlan.plan_sha256 }));
  expect(saved).toHaveBeenCalledOnce();
});
