// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { api, ApiResponseError } from "../../api/client";
import type { WeeklyTelegramStatus } from "../../api/notification-types";
import { OverlayProvider } from "../../design-system";
import { localeRuntime, setLocale } from "../../i18n";
import { WeeklyTelegramPanel } from "./weekly-telegram";

const available = {
  domains: [{ id: 1, name: "example.test" }], subscriptions: ["self-subscription"],
  chat_confirmed: true, revision: 0, scheduled: false, state: "disabled", settings: null,
} satisfies WeeklyTelegramStatus;

function show() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={client}><OverlayProvider>
    <WeeklyTelegramPanel onClose={() => undefined} subscriptions={[]}/>
  </OverlayProvider></QueryClientProvider>);
}
beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("en");
});
afterEach(() => { cleanup(); vi.restoreAllMocks(); });

it("waits for explicit consent and does not treat the schedule as a successful delivery", async () => {
  const read = vi.spyOn(api, "weeklyTelegram").mockResolvedValue(available);
  const action = vi.spyOn(api, "weeklyTelegramAction").mockImplementation(async () => {
    read.mockResolvedValue({ ...available, state: "enabled", scheduled: true, revision: 1 });
    return { state: "enabled" };
  });
  show();
  expect(await screen.findByText("Weekly delivery is disabled.")).toBeTruthy();
  const enable = screen.getByRole<HTMLButtonElement>("button", { name: "Enable weekly delivery" });
  expect(enable.disabled).toBe(true);
  expect(action).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("checkbox", { name: /Send this domain’s weekly review/ }));
  fireEvent.click(enable);
  await waitFor(() => expect(action).toHaveBeenCalledWith("enable", expect.objectContaining({
    domain_id: 1, subscription_id: "self-subscription", enabled: true, revision: 0,
  })));
  expect(await screen.findByText("Weekly delivery is scheduled.")).toBeTruthy();
  expect(screen.queryByText(/successfully delivered/)).toBeNull();
});

it("keeps weekly delivery blocked until the private chat confirmation succeeds", async () => {
  vi.spyOn(api, "weeklyTelegram").mockResolvedValue({ ...available, chat_confirmed: false });
  const action = vi.spyOn(api, "weeklyTelegramAction")
    .mockResolvedValueOnce({ state: "challenge_sent" }).mockRejectedValueOnce(new ApiResponseError(409, "weekly_telegram_binding_unavailable"));
  show();
  fireEvent.click(await screen.findByRole("button", { name: "Send confirmation code" }));
  await waitFor(() => expect(action).toHaveBeenCalledWith("begin", { domain_id: 1 }));
  fireEvent.change(await screen.findByLabelText("Code from your Telegram chat"), { target: { value: "A1B2C3D4E5F6" } });
  const confirm = screen.getByRole<HTMLButtonElement>("button", { name: "Confirm private chat" });
  await waitFor(() => expect(confirm.disabled).toBe(false));
  fireEvent.click(confirm);
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Enable weekly delivery" }).disabled).toBe(true);
  expect(action.mock.calls.map(([name]) => name)).toEqual(["begin", "confirm"]);
});
