// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import type { WorkstationSysmonPlan } from "../../api/agent-audit-types";
import { localeRuntime, setLocale, t } from "../../i18n";
import { WorkstationSysmonStatus } from "./workstation-sysmon-status";

beforeEach(() => { vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined); });
afterEach(() => { cleanup(); setLocale("ru"); vi.restoreAllMocks(); });

const off: WorkstationSysmonPlan = { state: "off", enabled: false, can_probe: true, limit: 16 };
const ready: WorkstationSysmonPlan = { ...off, state: "available", can_subscribe: true };
const on: WorkstationSysmonPlan = {
  state: "gap", enabled: true, can_stop: true, can_read: true, received_at: "2026-12-14T10:00:00Z",
  summary: { count: 3, present: 1, omitted: 2, more: true },
};
function renderPanel() {
  const client = new QueryClient();
  render(<QueryClientProvider client={client}>
    <WorkstationSysmonStatus agentId="fixture" revision={5} timeZone="UTC" sessionKey="test"/>
  </QueryClientProvider>);
  return client;
}
async function press(text: string) { fireEvent.click(await screen.findByRole("button", { name: text })); }

it.each(["ru", "en"] as const)("keeps the channel check distinct from the collection grant in %s", async locale => {
  setLocale(locale);
  const preview = vi.spyOn(api, "previewWorkstationSysmon").mockResolvedValueOnce(off)
    .mockResolvedValueOnce({ ...off, can_apply: true, plan_sha256: "checked" }).mockResolvedValueOnce(ready)
    .mockResolvedValueOnce({ ...ready, can_apply: true, plan_sha256: "reviewed" }).mockResolvedValue(on);
  const apply = vi.spyOn(api, "applyWorkstationSysmon").mockResolvedValueOnce({ status: "saved", enabled: false })
    .mockResolvedValue({ status: "saved", enabled: true });
  renderPanel();
  await press(t("agents.sysmon.probe"));
  expect(document.querySelector("details")).toBeNull();
  expect(screen.queryByText(/Установка Sysmon|Sysmon installation/i)).toBeNull();
  expect(await screen.findByText(t("agents.sysmon.probePreview"))).toBeTruthy();
  expect(apply).not.toHaveBeenCalled();
  await press(t("agents.sysmon.probeConfirm"));
  await press(t("agents.sysmon.subscribe"));
  expect(await screen.findByText(t("agents.sysmon.privacy"))).toBeTruthy();
  expect(screen.getByText(t("agents.sysmon.subscribePreview", { limit: 16 }))).toBeTruthy();
  expect(apply).toHaveBeenCalledTimes(1);
  await press(t("agents.sysmon.subscribeConfirm"));
  await waitFor(() => expect(apply).toHaveBeenLastCalledWith({
    agent_id: "fixture", expected_revision: 5, sysmon_1: "subscribe", plan_sha256: "reviewed",
  }));
  expect(await screen.findByText(t("agents.sysmon.gap"))).toBeTruthy();
  expect(screen.getByText(t("agents.sysmon.summary", { count: 3, present: 1, omitted: 2 }))).toBeTruthy();
  expect(screen.getByText(t("agents.sysmon.more"))).toBeTruthy();
  expect(preview).toHaveBeenCalledWith({ agent_id: "fixture", expected_revision: 5, sysmon_1: "inspect" });
});

it.each(["ru", "en"] as const)("shows scoped independent hashes only on demand and forgets them in %s", async locale => {
  setLocale(locale);
  const sha256 = "a".repeat(64);
  const main = { at: "2026-12-14T10:00:00Z", image: "C:\\Apps\\Fixture.exe" };
  const preview = vi.spyOn(api, "previewWorkstationSysmon").mockResolvedValueOnce(on)
    .mockResolvedValueOnce({ state: "recent", events: [
      { ...main, record: "11", sha256, hash_status: "present" },
      { ...main, record: "12", sha256: null, hash_status: "other" },
      { ...main, record: "13", sha256: null, hash_status: "missing" },
      { ...main, record: "14", sha256: null, hash_status: "invalid" },
    ] }).mockResolvedValue({ state: "hidden" });
  const client = renderPanel();
  expect(await screen.findByText(t("agents.sysmon.gap"))).toBeTruthy();
  expect(preview).toHaveBeenCalledTimes(1);
  expect(screen.queryByText(sha256)).toBeNull();
  await press(t("agents.sysmon.recent"));
  expect(await screen.findByText(sha256)).toBeTruthy();
  expect(screen.getByText(t("agents.sysmon.source"))).toBeTruthy();
  expect(screen.getByText(t("agents.sysmon.otherHash"))).toBeTruthy();
  expect(screen.getByText(t("agents.sysmon.noHash"))).toBeTruthy();
  expect(screen.getByText(t("agents.sysmon.invalidHash"))).toBeTruthy();
  expect(screen.getAllByText(main.image)).toHaveLength(4);
  expect(JSON.stringify(client.getQueriesData({}))).not.toContain(sha256);
  await press(t("agents.sysmon.hide"));
  expect(screen.queryByText(sha256)).toBeNull();
  await press(t("agents.sysmon.recent"));
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(screen.queryByText(sha256)).toBeNull();
});

it("rejects a changed plan and does not auto-apply it", async () => {
  vi.spyOn(api, "previewWorkstationSysmon").mockResolvedValueOnce(ready)
    .mockResolvedValueOnce({ ...ready, limit: 32, can_apply: true, plan_sha256: "stale" }).mockResolvedValue(off);
  const apply = vi.spyOn(api, "applyWorkstationSysmon");
  renderPanel();
  await press(t("agents.sysmon.subscribe"));
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(apply).not.toHaveBeenCalled();
  expect(screen.queryByText(t("agents.sysmon.subscribeConfirm"))).toBeNull();
});

it("requires a withdrawal preview, with no new collection actions on an old MSI", async () => {
  vi.spyOn(api, "previewWorkstationSysmon").mockResolvedValueOnce(on)
    .mockResolvedValueOnce({ ...on, can_apply: true, plan_sha256: "stop" }).mockResolvedValue({ state: "upgrade" });
  const apply = vi.spyOn(api, "applyWorkstationSysmon").mockResolvedValue({ status: "saved", enabled: false });
  renderPanel();
  await press(t("agents.sysmon.stop"));
  expect(await screen.findByText(t("agents.sysmon.stopPreview"))).toBeTruthy();
  expect(apply).not.toHaveBeenCalled();
  await press(t("agents.sysmon.stopConfirm"));
  expect(await screen.findByText(t("agents.auditPlan.upgrade"))).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
});
