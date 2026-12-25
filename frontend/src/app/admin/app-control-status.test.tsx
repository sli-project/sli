// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import type { AppControlPlan } from "../../api/agent-audit-types";
import { t, type MessageKey } from "../../i18n";
import { AppControlStatus } from "./app-control-status";

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

const channel = "Microsoft-Windows-CodeIntegrity/Operational";
const now = "2026-12-12T12:00:00Z";
const active: AppControlPlan = {
  state: "observed", revision: 4, channel, fresh_seconds: 150, subscribed: true,
  observation: {
    observed_at: now, from_utc: "2026-12-11T12:00:00Z", enabled: true, status: "partial",
    owner: "managed_by_gpo", management: "none", clock_difference_seconds: -60, supported: [3076, 3077, 3089],
    events: [
      { id: 3076, record: "51", at: now, activity: null },
      { id: 3077, record: "52", at: now, activity: "one" },
      { id: 3089, record: "53", at: now, activity: "one" },
      { id: 3089, record: "54", at: now, activity: null },
      { id: 8029, record: "55", at: now, activity: null },
    ],
  },
};

function open() {
  render(<QueryClientProvider client={new QueryClient()}>
    <AppControlStatus agentId="fixture" revision={4} timeZone="UTC"/>
  </QueryClientProvider>);
}

it.each(["probe", "subscribe", "enable", "restore", "stop"] as const)(
  "requires a fresh separate plan and confirmation for %s", async action => {
    const plan = { ...active, subscribed: action === "stop", ["can_" + action]: true, can_apply: true, plan_sha256: "digest" };
    const preview = vi.spyOn(api, "previewAppControl").mockResolvedValue(plan);
    const apply = vi.spyOn(api, "applyAppControl").mockResolvedValue({ status: "saved", subscribed: action === "subscribe" });
    open();
    fireEvent.click(await screen.findByRole("button", { name: t(`agents.appControl.${action}`) }));
    const confirm = await screen.findByRole("button", { name: t("agents.appControl.confirm") });
    const input = { agent_id: "fixture", expected_revision: 4, app_control: "integrity", action };
    expect(preview).toHaveBeenLastCalledWith(input);
    expect(apply).not.toHaveBeenCalled();
    fireEvent.click(confirm);
    await waitFor(() => expect(apply).toHaveBeenCalledWith({ ...input, plan_sha256: "digest" }));
  });

it("keeps audit, block and signature distinct, matching only one decision by ActivityID without details markup", async () => {
  vi.spyOn(api, "previewAppControl").mockResolvedValue(active);
  open();
  expect(await screen.findByText(/^3076 ·/)).toBeTruthy();
  expect(document.querySelector("details")).toBeNull();
  expect(screen.getByText(/^3077 ·/)).toBeTruthy();
  expect(screen.getByText(/-60/)).toBeTruthy();
  expect(screen.getByText(t("agents.appControl.sample"))).toBeTruthy();
  expect(screen.getByText(/^3089 ·/)).toBeTruthy();
  expect(screen.getByText(/#53 → 3077 #52/)).toBeTruthy();
  expect(screen.getByText(/#54 ·/)).toBeTruthy();
  expect(screen.queryByText(/8029/)).toBeNull();
  expect(screen.queryByRole("button", { name: t("agents.appControl.enable") })).toBeNull();
  expect(screen.queryByRole("button", { name: t("agents.appControl.restore") })).toBeNull();
});

it("switching a log discards the previous preview and subscription facts", async () => {
  const preview = vi.spyOn(api, "previewAppControl").mockResolvedValue({ ...active, can_apply: true, plan_sha256: "digest" });
  open();
  fireEvent.click(await screen.findByRole("button", { name: t("agents.appControl.stop") }));
  await screen.findByRole("button", { name: t("agents.appControl.confirm") });
  preview.mockResolvedValue({ state: "hidden" });
  fireEvent.change(screen.getByRole("combobox"), { target: { value: "deployment" } });
  await screen.findByText(t("agents.appControl.hidden"));
  expect(preview).toHaveBeenLastCalledWith({ agent_id: "fixture", expected_revision: 4, app_control: "deployment", action: "inspect" });
  expect(screen.queryByRole("button")).toBeNull();
  expect(screen.queryByText(/3077/)).toBeNull();
});

it.each(["upgrade", "hidden", "pending", "offline", "paused", "changed", "unconfirmed", "observed"])(
  "suppresses expired or ineligible data for %s", async state => {
    vi.spyOn(api, "previewAppControl").mockResolvedValue({ ...active, state, fresh_seconds: 0, subscribed: false });
    open();
    const expected = state === "observed" ? "no_current_report" : state;
    await screen.findByText(t(("agents.appControl." + expected) as MessageKey));
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.queryByText(/3089/)).toBeNull();
  });
