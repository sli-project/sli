// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import type { DefenderPlan } from "../../api/agent-audit-types";
import { t } from "../../i18n";
import { DefenderStatus } from "./defender-status";

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

function open() {
  render(<QueryClientProvider client={new QueryClient()}>
    <DefenderStatus agentId="fixture" revision={4} timeZone="UTC"/>
  </QueryClientProvider>);
}

const snapshot: DefenderPlan = {
  state: "observed", enabled: true, fresh_seconds: 120,
  observation: {
    revision: 4, observed_at: "2026-09-02T12:00:00Z", from_utc: "2026-09-01T12:00:00Z",
    engine_version: "1.1.12345.4", snapshot: { state: "available", components: { antivirus_enabled: true, tamper_protected: false } },
    journal: "partial", counts: { "1116": 2, "1117": 1, "1122": 4, "5013": 1, "999": 9 },
  },
};

it("requires a separate confirmation and never includes a Windows write in the Defender request", async () => {
  const preview = vi.spyOn(api, "previewDefender").mockResolvedValue({ state: "off", enabled: false, can_apply: true, plan_sha256: "digest" });
  const apply = vi.spyOn(api, "applyDefender").mockResolvedValue({ status: "saved", enabled: true });
  open();
  const sw = await screen.findByRole("switch", { name: t("agents.auditTable.ws.defender.title") });
  await waitFor(() => expect(sw).toHaveProperty("disabled", false));
  expect(document.querySelector("details")).toBeNull();
  fireEvent.click(sw);
  const confirm = await screen.findByRole("button", { name: t("agents.defender.confirm") });
  const input = { agent_id: "fixture", expected_revision: 4, defender_observation: true };
  expect(preview).toHaveBeenLastCalledWith(input);
  expect(apply).not.toHaveBeenCalled();
  fireEvent.click(confirm);
  await waitFor(() => expect(apply).toHaveBeenCalledWith({ ...input, plan_sha256: "digest" }));
});

it("keeps separate facts for detections, actions, blocked changes, current state and incomplete sampling without explanatory paragraphs", async () => {
  vi.spyOn(api, "previewDefender").mockResolvedValue(snapshot);
  open();
  expect(await screen.findByText("1.1.12345.4")).toBeTruthy();
  expect(screen.getByText(t("agents.defender.offValue"))).toBeTruthy();
  expect(screen.getByText(t("agents.defender.partial"))).toBeTruthy();
  expect(document.querySelector("details")).toBeNull();
  expect(screen.queryByText(/Обнаружение не доказывает заражение|detection alone does not establish/i)).toBeNull();
  for (const id of ["1116", "1117", "1122", "5013"]) expect(screen.getByText(new RegExp("^" + id + " "))).toBeTruthy();
  expect(screen.queryByText(/999/)).toBeNull();
});

it.each(["hidden", "upgrade", "changed", "no_current_report", "off", "offline", "paused", "pending"])(
  "suppresses previous observations while %s", async state => {
    const preview = vi.spyOn(api, "previewDefender").mockResolvedValue({ ...snapshot, state, enabled: false });
    open();
    await waitFor(() => expect(preview).toHaveBeenCalled());
    if (state === "hidden") await waitFor(() => expect(screen.queryByRole("switch")).toBeNull());
    else await screen.findByRole("status");
    expect(screen.queryByText("1.1.12345.4")).toBeNull();
    expect(screen.queryByText(/1116/)).toBeNull();
    if (state !== "off" && state !== "hidden") expect(screen.getByRole("switch")).toHaveProperty("disabled", true);
  });

it("expires a stale response even before the next network reply", async () => {
  vi.spyOn(api, "previewDefender").mockResolvedValue({ ...snapshot, fresh_seconds: 0 });
  open();
  await screen.findByText(t("agents.defender.no_current_report"));
  expect(screen.queryByText("1.1.12345.4")).toBeNull();
});
