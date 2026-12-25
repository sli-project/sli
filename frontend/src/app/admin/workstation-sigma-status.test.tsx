// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import type { WorkstationSigmaPlan } from "../../api/agent-audit-types";
import { localeRuntime, setLocale, t } from "../../i18n";
import { WorkstationSigmaStatus } from "./workstation-sigma-status";

beforeEach(() => { vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined); });
afterEach(() => { cleanup(); setLocale("ru"); vi.restoreAllMocks(); });

const off: WorkstationSigmaPlan = { state: "off", rules: 2, enabled: false, can_enable: true, can_stop: false };
const on: WorkstationSigmaPlan = {
  state: "active", rules: 2, enabled: true, can_enable: false, can_stop: true, until_utc: "2026-12-15T09:00:00Z",
  counters: { observed: 10, image: 6, unavailable: 3, too_long: 1, evaluated: 5, matches: 0, last_seen: "2026-12-14T10:00:00Z" },
};
function open() {
  render(<QueryClientProvider client={new QueryClient()}>
    <WorkstationSigmaStatus agentId="fixture" revision={5} timeZone="UTC" sessionKey="test"/>
  </QueryClientProvider>);
}

it.each(["ru", "en"] as const)("requires a separate privacy preview without a Windows change in %s", async locale => {
  setLocale(locale);
  const preview = vi.spyOn(api, "previewWorkstationSigma").mockResolvedValueOnce(off)
    .mockResolvedValueOnce({ ...off, can_apply: true, plan_sha256: "reviewed" }).mockResolvedValue(on);
  const apply = vi.spyOn(api, "applyWorkstationSigma").mockResolvedValue({ status: "saved", enabled: true });
  open();
  const sw = await screen.findByRole("switch", { name: t("agents.auditTable.optional.sigma.title") });
  await waitFor(() => expect(sw).toHaveProperty("disabled", false));
  expect(document.querySelector("details")).toBeNull();
  expect(screen.queryByText(/Оба правила требуют|Both rules need/i)).toBeNull();
  fireEvent.click(sw);
  const confirm = await screen.findByRole("button", { name: t("agents.stationSigma.confirm") });
  expect(screen.getByText(t("agents.stationSigma.privacy"))).toBeTruthy();
  expect(screen.getByText(t("agents.stationSigma.preview"))).toBeTruthy();
  expect(apply).not.toHaveBeenCalled();
  const body = { agent_id: "fixture", expected_revision: 5, sigma_4688: true };
  expect(preview).toHaveBeenLastCalledWith(body);
  fireEvent.click(confirm);
  await waitFor(() => expect(apply).toHaveBeenCalledWith({ ...body, plan_sha256: "reviewed" }));
  expect(await screen.findByText(t("agents.stationSigma.incomplete"))).toBeTruthy();
  expect(screen.getByText(t("agents.stationSigma.waiting"))).toBeTruthy();
  expect(screen.getByText(t("agents.stationSigma.unavailable"))).toBeTruthy();
  expect(document.body.textContent).not.toMatch(/[{}]/);
});

it("displays counts only and never sends a stale withdrawal", async () => {
  vi.spyOn(api, "previewWorkstationSigma").mockResolvedValueOnce({ ...on, command: "private-argument" } as WorkstationSigmaPlan)
    .mockResolvedValueOnce({ ...on, state: "changed", can_apply: true, plan_sha256: "stale" }).mockResolvedValue(off);
  const apply = vi.spyOn(api, "applyWorkstationSigma");
  open();
  const sw = await screen.findByRole("switch", { name: t("agents.auditTable.optional.sigma.title") });
  await waitFor(() => expect(sw).toHaveProperty("disabled", false));
  fireEvent.click(sw);
  expect(screen.queryByText(/private-argument/)).toBeNull();
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(apply).not.toHaveBeenCalled();
});

it("explains pending packets before withdrawal and allows cancellation", async () => {
  vi.spyOn(api, "previewWorkstationSigma").mockResolvedValue({ ...on, can_apply: true, plan_sha256: "stop" });
  const apply = vi.spyOn(api, "applyWorkstationSigma");
  open();
  const sw = await screen.findByRole("switch", { name: t("agents.auditTable.optional.sigma.title") });
  await waitFor(() => expect(sw).toHaveProperty("disabled", false));
  fireEvent.click(sw);
  expect(await screen.findByText(t("agents.stationSigma.withdraw"))).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: t("pluginPage.checks.cancel") }));
  expect(apply).not.toHaveBeenCalled();
});

it.each(["upgrade", "rules", "paused", "unconfirmed", "excluded"] as const)("does not offer approval for %s", async state => {
  vi.spyOn(api, "previewWorkstationSigma").mockResolvedValue({ state, can_enable: false });
  open();
  await screen.findByRole("status");
  expect(screen.getByRole("switch", { name: t("agents.auditTable.optional.sigma.title") })).toHaveProperty("disabled", true);
  expect(screen.queryByRole("button")).toBeNull();
});
