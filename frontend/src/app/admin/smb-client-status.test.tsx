// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import type { AppControlPlan } from "../../api/agent-audit-types";
import { t, type MessageKey } from "../../i18n";
import { SmbClientStatus } from "./app-control-status";

afterEach(() => { cleanup(); vi.restoreAllMocks(); });
const provider = "Microsoft-Windows-SMBClient";
const channel = provider + "/Security";
const at = "2026-12-13T12:00:00Z";
const sample: NonNullable<AppControlPlan["observation"]> = {
  provider, channel, observed_at: at, from_utc: at, enabled: true, event_version: 0, status: "read",
  owner: "managed_by_gpo", management: "none", supported: [31017], events: [{ id: 31017, record: "18", at }],
};
const active: AppControlPlan = { state: "observed", channel, provider, revision: 4, subscribed: true, fresh_seconds: 180, observation: sample };

function open() {
  render(<QueryClientProvider client={new QueryClient()}>
    <SmbClientStatus agentId="fixture" revision={4} timeZone="UTC"/>
  </QueryClientProvider>);
}

it("shows only rejected guest logons and the manifest version, with no write under Group Policy and no details markup", async () => {
  const inspect = vi.spyOn(api, "previewAppControl").mockResolvedValue(active);
  open();
  await screen.findByText(/^31017 ·/);
  expect(document.querySelector("details")).toBeNull();
  expect(screen.getByText(t("agents.appControl.smb.version", { version: "0" }))).toBeTruthy();
  expect(screen.queryByText(/оставляет без изменений гостевой|leaves guest access/i)).toBeNull();
  expect(screen.queryByText(/31018|31022/)).toBeNull();
  expect(inspect).toHaveBeenCalledWith({ agent_id: "fixture", expected_revision: 4, app_control: "smb_client", action: "inspect" });
  expect(screen.queryByRole("button", { name: t("agents.appControl.enable") })).toBeNull();
});

it.each(["unsupported", "changed", "denied", "unavailable", "partial", "read"])("distinguishes %s from other states", async status => {
  vi.spyOn(api, "previewAppControl").mockResolvedValue({ ...active, observation: { ...sample, status, events: [] } });
  open();
  const key = ["unsupported", "changed"].includes(status) ? "smb." + status
    : status === "partial" ? "smb.incomplete" : status === "read" ? "smb.empty" : status;
  await screen.findByText((_, el) => el?.tagName === "P" && !!el.textContent?.startsWith(t(("agents.appControl." + key) as MessageKey)));
  if (status !== "read") expect(screen.queryByText(t("agents.appControl.smb.empty"))).toBeNull();
});

it.each([
  { ...sample, provider: "Microsoft-Windows-SMBServer" }, { ...sample, channel: "Security" },
  { ...sample, event_version: 256 }, { ...sample, event_version: null },
  { ...sample, supported: [31017, 31022] }, { ...sample, events: [{ ...sample.events[0], id: 31018 }] },
])("suppresses inconsistent client data %j", async observation => {
  vi.spyOn(api, "previewAppControl").mockResolvedValue({ ...active, observation });
  open();
  await screen.findByRole("alert");
  expect(screen.queryByText(/#18/)).toBeNull();
});

it.each(["enable", "subscribe"] as const)("requires a separate preview and confirmation for %s", async action => {
  const enabled = action === "subscribe";
  const plan = { ...active, subscribed: false, can_apply: true, plan_sha256: "digest", ["can_" + action]: true,
    observation: { ...sample, enabled, owner: "ok", status: enabled ? "available" : "disabled", events: [] } };
  const preview = vi.spyOn(api, "previewAppControl").mockResolvedValue(plan);
  const apply = vi.spyOn(api, "applyAppControl").mockResolvedValue({ status: "saved", subscribed: enabled });
  open();
  fireEvent.click(await screen.findByRole("button", { name: t(("agents.appControl." + action) as MessageKey) }));
  const confirm = await screen.findByRole("button", { name: t("agents.appControl.confirm") });
  const input = { agent_id: "fixture", expected_revision: 4, app_control: "smb_client", action };
  expect(preview).toHaveBeenLastCalledWith(input);
  expect(apply).not.toHaveBeenCalled();
  expect(screen.getByText(t(enabled ? "agents.appControl.smb.subscribe" : "agents.appControl.smb.enable"))).toBeTruthy();
  fireEvent.click(confirm);
  await waitFor(() => expect(apply).toHaveBeenCalledWith({ ...input, plan_sha256: "digest" }));
});
