// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, type AgentItem } from "../../api/client";
import type { NpsAuditPlan } from "../../api/nps-audit-types";
import { localeRuntime, setLocale, t } from "../../i18n";
import { AgentNpsAudit } from "./agent-nps-audit";

const agent: AgentItem = {
  id: "00000000-0000-4000-8000-000000000001", host_id: "00000000-0000-4000-8000-000000000002", status: "active",
  host_name: "fixture-nps", last_seen: null, policy_revision: 7, applied_policy_revision: 7, rights_probe: {}, certificates: [],
  assigned_modules: [{ module_id: "sli.vpn-nps", enabled: true, config: {} }],
};
const plan: NpsAuditPlan = {
  policy_revision: 7, availability: "ready", manage: false, can_enable: true, can_restore: false, can_apply: false,
  event_ids: [6272, 6273], windows: { service: "running", state: "missing", actual_mask: 1, original_mask: null, policy_name: null, enabled_at: null },
  accounting_state: "read_failed", proposed_mask: null, plan_sha256: "a".repeat(64),
};

function view(onSaved = vi.fn().mockResolvedValue(undefined)) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  render(<QueryClientProvider client={client}><AgentNpsAudit agent={agent} timeZone="UTC" onSaved={onSaved}/></QueryClientProvider>);
  return onSaved;
}

beforeEach(() => vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined));
afterEach(() => { cleanup(); setLocale("ru"); vi.restoreAllMocks(); });

describe("Network Policy Server audit", () => {
  it.each(["ru", "en"] as const)("keeps a gated NPS module unavailable in %s", async (locale) => {
    setLocale(locale);
    vi.spyOn(api, "npsAuditPlan").mockResolvedValue({ ...plan, availability: "hidden", can_enable: false, windows: null,
      security_packet: { state: "received" }, accounting_packet: { state: "received" } });
    view();
    expect(await screen.findByText(t("agents.npsAudit.availability.hidden"))).toBeTruthy();
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.queryByText(t("agents.npsAudit.packet.note"))).toBeNull();
    expect(screen.queryByText(t("agents.npsAudit.packet.accountingNote"))).toBeNull();
  });

  it.each(["ru", "en"] as const)("separates a late Security poll from a recent packet and Accounting in %s", async (locale) => {
    setLocale(locale);
    vi.spyOn(api, "npsAuditPlan").mockResolvedValue({
      ...plan, security_packet: { state: "received", received_at: "2026-12-14T03:05:00Z",
        observed_at: "2026-12-14T01:00:00Z", observation_stale: true },
      accounting_packet: { state: "paused" },
    });
    view();
    expect(await screen.findByText(t("agents.npsAudit.packet.note"))).toBeTruthy();
    expect(screen.getByText(t("agents.npsAudit.packet.active"))).toBeTruthy();
    expect(screen.getByText(t("agents.npsAudit.packet.lastCheckOld"))).toBeTruthy();
    expect(screen.getByText(t("agents.npsAudit.packet.paused"))).toBeTruthy();
    expect(screen.queryByText(t("agents.npsAudit.packet.accountingNote"))).toBeNull();
    expect(screen.getByText(t("agents.npsAudit.failureMissing"))).toBeTruthy();
  });

  it("previews the fixed success and failure setting and leaves the Accounting stream independent", async () => {
    const preview = vi.spyOn(api, "npsAuditPlan").mockImplementation(async ({ action }) => action === "enable"
      ? { ...plan, can_apply: true, proposed_mask: 3 } : plan);
    const apply = vi.spyOn(api, "applyNpsAuditPlan").mockResolvedValue({ policy_revision: 8 });
    const onSaved = view();
    expect(await screen.findByText(t("agents.npsAudit.accounting.read_failed"))).toBeTruthy();
    expect(screen.getByText(t("agents.npsAudit.failureMissing"))).toBeTruthy();
    const enable = screen.getByRole("button", { name: t("agents.npsAudit.previewEnable") });
    fireEvent.click(enable);
    expect(await screen.findByText(t("agents.npsAudit.enableHelp"))).toBeTruthy();
    expect(screen.getByText(`${t("agents.npsAudit.proposedMask")} · ${t("agents.auditMask.both")}`)).toBeTruthy();
    expect(apply).not.toHaveBeenCalled();
    const input = { agent_id: agent.id, expected_revision: 7, action: "enable" };
    expect(preview).toHaveBeenCalledWith(input);
    fireEvent.click(screen.getByRole("button", { name: t("agents.auditPlan.apply") }));
    await waitFor(() => expect(apply).toHaveBeenCalledExactlyOnceWith({ ...input, plan_sha256: plan.plan_sha256 }));
    expect(onSaved).toHaveBeenCalledOnce();
  });

  it.each(["ru", "en"] as const)("describes a partial audit mask in %s", async (locale) => {
    setLocale(locale);
    vi.spyOn(api, "npsAuditPlan").mockResolvedValue({ ...plan, windows: { ...plan.windows!, actual_mask: 2 } });
    view();
    expect(await screen.findByText(t("agents.npsAudit.successMissing"))).toBeTruthy();
  });

  it("shows GPO ownership and gives a separate preview for revoking an existing consent", async () => {
    const blocked = { ...plan, manage: true, can_enable: false, can_restore: true,
      windows: { ...plan.windows!, state: "managed_by_gpo" as const, policy_name: "Example NPS GPO" } };
    const preview = vi.spyOn(api, "npsAuditPlan").mockImplementation(async ({ action }) => action === "restore"
      ? { ...blocked, can_apply: true, proposed_mask: 1 } : blocked);
    const apply = vi.spyOn(api, "applyNpsAuditPlan").mockResolvedValue({ policy_revision: 8 });
    view();
    expect(await screen.findByText(/Example NPS GPO/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: t("agents.npsAudit.previewEnable") })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: t("agents.npsAudit.previewRestore") }));
    expect(await screen.findByText(t("agents.npsAudit.restoreHelp"))).toBeTruthy();
    expect(apply).not.toHaveBeenCalled();
    const input = { agent_id: agent.id, expected_revision: 7, action: "restore" };
    expect(preview).toHaveBeenCalledWith(input);
    fireEvent.click(screen.getByRole("button", { name: t("agents.npsAudit.confirmRestore") }));
    await waitFor(() => expect(apply).toHaveBeenCalledExactlyOnceWith({ ...input, plan_sha256: plan.plan_sha256 }));
  });
});
