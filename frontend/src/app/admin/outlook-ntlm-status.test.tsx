// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import type { AppControlPlan } from "../../api/agent-audit-types";
import { t, type MessageKey } from "../../i18n";
import { OutlookNtlmStatus } from "./app-control-status";

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

const provider = "Microsoft-Windows-NTLM";
const channel = provider + "/Operational";
const at = "2026-12-12T12:00:00Z";
const sample: NonNullable<AppControlPlan["observation"]> = {
  provider, channel, observed_at: at, from_utc: at, enabled: true, enhanced_logging: true, status: "read",
  owner: "managed_by_gpo", management: "none", supported: [4020, 4021], events: [
    { id: 4020, record: "18", at, process_match: "classic_path" },
    { id: 4021, record: "19", at, process_match: "new_name" },
    { id: 4021, record: "20", at, process_match: "olk_stem" },
  ],
};
const active: AppControlPlan = {
  state: "observed", channel, provider, revision: 4, subscribed: true, fresh_seconds: 180, observation: sample,
};

function open() {
  render(<QueryClientProvider client={new QueryClient()}>
    <OutlookNtlmStatus agentId="fixture" revision={4} timeZone="UTC"/>
  </QueryClientProvider>);
}

it("separates filename evidence from a standard path and keeps both levels visible without details or explanatory paragraphs", async () => {
  const inspect = vi.spyOn(api, "previewAppControl").mockResolvedValue(active);
  open();
  expect(await screen.findByText(/^4020 ·/)).toBeTruthy();
  expect(document.querySelector("details")).toBeNull();
  expect(screen.getAllByText(/^4021 ·/)).toHaveLength(2);
  expect(screen.getByText(t("agents.appControl.outlook.olk_stem"))).toBeTruthy();
  expect(screen.getByText(t("agents.appControl.outlook.classic_path"))).toBeTruthy();
  expect(screen.getByText(t("agents.appControl.outlook.new_name"))).toBeTruthy();
  expect(screen.queryByText(/Windows 11|Подлинность приложения|Application authenticity/i)).toBeNull();
  expect(screen.getByText(t("agents.appControl.outlook.allowed"))).toBeTruthy();
  expect(inspect).toHaveBeenCalledWith({ agent_id: "fixture", expected_revision: 4, app_control: "outlook_ntlm", action: "inspect" });
  expect(screen.queryByRole("button", { name: t("agents.appControl.enable") })).toBeNull();
});

it.each(["unsupported", "policy_disabled", "policy_unknown", "denied", "disabled", "unavailable", "partial", "read"])(
  "does not collapse %s into a zero count", async status => {
    vi.spyOn(api, "previewAppControl").mockResolvedValue({ ...active, observation: { ...sample, status, events: [] } });
    open();
    const key = status === "unsupported" ? "outlook.unsupported"
      : status === "partial" ? "outlook.incomplete" : status === "read" ? "outlook.empty" : status;
    await screen.findByText((_, element) => element?.tagName === "P"
      && !!element.textContent?.startsWith(t(("agents.appControl." + key) as MessageKey)));
    if (status !== "read") expect(screen.queryByText(t("agents.appControl.outlook.empty"))).toBeNull();
    expect(screen.queryByText(/#18/)).toBeNull();
  });

it.each([
  { ...sample, provider: "other" }, { ...sample, channel: "Security" }, { ...sample, enhanced_logging: false },
  { ...sample, supported: [4020] }, { ...sample, events: [{ ...sample.events[0], id: 4022 }] },
  { ...sample, events: [{ ...sample.events[0], process_match: undefined }] },
])("hides mismatching client evidence %j", async observation => {
  vi.spyOn(api, "previewAppControl").mockResolvedValue({ ...active, observation });
  open();
  await screen.findByRole("alert");
  expect(screen.queryByText(/#18/)).toBeNull();
  expect(screen.queryByText(t("agents.appControl.outlook.empty"))).toBeNull();
});

it.each(["enable", "subscribe"] as const)("keeps %s separate with its own preview and confirmation", async action => {
  const enabled = action === "subscribe";
  const plan = { ...active, subscribed: false, can_apply: true, plan_sha256: "digest", ["can_" + action]: true,
    observation: { ...sample, enabled, owner: "ok", status: enabled ? "available" : "disabled", events: [] } };
  const preview = vi.spyOn(api, "previewAppControl").mockResolvedValue(plan);
  const apply = vi.spyOn(api, "applyAppControl").mockResolvedValue({ status: "saved", subscribed: enabled });
  open();
  fireEvent.click(await screen.findByRole("button", { name: t(("agents.appControl." + action) as MessageKey) }));
  const confirm = await screen.findByRole("button", { name: t("agents.appControl.confirm") });
  const input = { agent_id: "fixture", expected_revision: 4, app_control: "outlook_ntlm", action };
  expect(preview).toHaveBeenLastCalledWith(input);
  expect(apply).not.toHaveBeenCalled();
  expect(screen.getByText(t(enabled ? "agents.appControl.outlook.subscribe" : "agents.appControl.explain.enable"))).toBeTruthy();
  fireEvent.click(confirm);
  await waitFor(() => expect(apply).toHaveBeenCalledWith({ ...input, plan_sha256: "digest" }));
});
