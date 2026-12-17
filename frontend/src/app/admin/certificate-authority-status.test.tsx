// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import type { CaPlan } from "../../api/certificate-authority-types";
import { localeRuntime, setLocale, t } from "../../i18n";
import { CertificateAuthorityStatus } from "./certificate-authority-status";

const plan: CaPlan = {
  state: "off", revision: 4, subscribed: false, channel: "Security", provider: "Microsoft-Windows-Security-Auditing",
  window_hours: 24, limit: 64, event_ids: [4882, 4885], can_probe: true, can_subscribe: false,
  can_stop: false, can_apply: false, plan_sha256: "a".repeat(64), age_seconds: null, received_at: null, fresh_seconds: null,
  observed_at: null, from_utc: null, events: [],
};
const observed = {
  observed_at: "2026-12-01T12:00:00Z", from_utc: "2026-11-30T12:00:00Z",
  received_at: "2026-12-01T12:00:05Z", age_seconds: 15, fresh_seconds: 500,
};
const request = { agent_id: "fixture-server", expected_revision: 4 };

function mount() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  render(<QueryClientProvider client={client}>
    <CertificateAuthorityStatus agentId="fixture-server" revision={4} sessionKey="fixture" timeZone="UTC"/>
  </QueryClientProvider>);
  expect(api.previewCertificateAuthority).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText(t("agents.ca.title")));
}

beforeEach(() => vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined));
afterEach(() => { cleanup(); setLocale("ru"); vi.restoreAllMocks(); });

describe("CA header diagnostics", () => {
  it.each(["ru", "en"] as const)("previews both steps, allows cancellation and explicitly stops (%s)", async locale => {
    setLocale(locale);
    let current = plan;
    const preview = vi.spyOn(api, "previewCertificateAuthority").mockImplementation(async input => {
      if (input.expected_revision !== current.revision) throw new Error("409");
      return { ...current, can_apply: input.action !== "inspect" };
    });
    const apply = vi.spyOn(api, "applyCertificateAuthority").mockImplementation(async input => {
      if (input.expected_revision !== current.revision) throw new Error("409");
      current = input.action === "probe" ? { ...plan, ...observed, state: "available", can_subscribe: true }
        : input.action === "subscribe" ? { ...plan, revision: 7, state: "waiting", can_probe: false, subscribed: true, can_stop: true }
        : { ...plan, revision: 8 };
      return { status: "saved", subscribed: current.subscribed, revision: current.revision };
    });
    mount();
    await screen.findByText(t("agents.ca.off"));
    expect(preview).toHaveBeenCalledWith({ ...request, action: "inspect" });
    expect(screen.queryByText(t("agents.ca.previewSubscribe"))).toBeNull();
    fireEvent.click(screen.getByText(t("agents.ca.previewProbe")));
    await screen.findByText(t("agents.ca.helpProbe"));
    expect(apply).not.toHaveBeenCalled();
    fireEvent.click(screen.getByText(t("agents.cancel")));
    expect(apply).not.toHaveBeenCalled();
    for (const [action, open, help, save] of [
      ["probe", "agents.ca.previewProbe", "agents.ca.helpProbe", "agents.ca.confirmProbe"],
      ["subscribe", "agents.ca.previewSubscribe", "agents.ca.helpSubscribe", "agents.ca.confirmSubscribe"],
      ["stop", "agents.ca.previewStop", "agents.ca.helpStop", "agents.ca.confirmStop"],
    ] as const) {
      const button = await screen.findByText(t(open));
      await waitFor(() => expect(button.hasAttribute("disabled")).toBe(false));
      fireEvent.click(button);
      await screen.findByText(t(help));
      const expected = { ...request, expected_revision: current.revision, action };
      expect(preview).toHaveBeenCalledWith(expected);
      fireEvent.click(screen.getByText(t(save)));
      await waitFor(() => expect(apply).toHaveBeenCalledWith({ ...expected, plan_sha256: plan.plan_sha256 }));
    }
    await screen.findByText(t("agents.ca.off"));
    expect(preview).toHaveBeenLastCalledWith({ ...request, expected_revision: 8, action: "inspect" });
    expect(screen.queryByRole("alert")).toBeNull();
    expect(apply).toHaveBeenCalledTimes(3);
  });

  it.each(["partial", "read"] as const)("renders %s sample and receipt time", async state => {
    vi.spyOn(api, "previewCertificateAuthority").mockResolvedValue({
      ...plan, ...observed, state, can_stop: true, subscribed: true,
      events: state === "partial" ? [{ id: 4885, record: "9007199254740993", at: observed.observed_at }] : [],
    });
    mount();
    await screen.findByText(t(`agents.ca.${state}`));
    expect(screen.getByText(/15 (с|seconds)/)).toBeTruthy();
    if (state === "partial") {
      fireEvent.click(screen.getByText(t("agents.ca.list", { count: 1 })));
      expect(screen.getByText(/9007199254740993/)).toBeTruthy();
    } else expect(screen.getByText(t("agents.ca.empty"))).toBeTruthy();
  });

  it.each(["missing", "upgrade", "stopped", "offline", "stale", "denied", "changed"] as const)(
    "never offers reading or shows old records for %s", async state => {
      vi.spyOn(api, "previewCertificateAuthority").mockResolvedValue({
        ...plan, state, can_subscribe: true, events: [{ id: 4882, record: "4555555", at: observed.observed_at }],
      });
      mount();
      await screen.findByText(t(`agents.ca.${state}`));
      expect(screen.queryByText(t("agents.ca.previewSubscribe"))).toBeNull();
      expect(screen.queryByText(/4555555/)).toBeNull();
    },
  );

  it("rejects a preview for another revision", async () => {
    vi.spyOn(api, "previewCertificateAuthority").mockImplementation(async input =>
      input.action === "inspect" ? plan : { ...plan, revision: 5, can_apply: true });
    const apply = vi.spyOn(api, "applyCertificateAuthority");
    mount();
    fireEvent.click(await screen.findByText(t("agents.ca.previewProbe")));
    await screen.findByRole("alert");
    expect(apply).not.toHaveBeenCalled();
    expect(screen.queryByText(t("agents.ca.confirmProbe"))).toBeNull();
  });
});
