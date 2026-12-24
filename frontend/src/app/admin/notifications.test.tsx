// @vitest-environment jsdom
import { chooseOption } from "../../../tests/select-option";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { NotificationWorkspace } from "../../api/notification-types";
import { api, ApiResponseError } from "../../api/client";
import { OverlayProvider } from "../../design-system";
import { localeRuntime, setLocale, t } from "../../i18n";

const mock = vi.hoisted(() => ({ list: vi.fn(), update: vi.fn(), save: vi.fn(), test: vi.fn(), telegram: vi.fn(), smtpStatus: vi.fn(), smtpSave: vi.fn(), schedules: vi.fn(), saveSchedule: vi.fn(), definition: vi.fn(), bootstrap: vi.fn() }));
vi.mock("../../api/client", async (original) => {
  const actual = await original<typeof import("../../api/client")>();
  return { ...actual, api: { ...actual.api, notificationWorkspace: (params: URLSearchParams) => mock.list(params),
    bootstrap: () => mock.bootstrap(),
    updateNotificationChannel: (...args: unknown[]) => mock.update(...args),
    saveNotificationSubscription: (...args: unknown[]) => mock.save(...args),
    testNotificationChannel: (...args: unknown[]) => mock.test(...args),
    notificationSchedules: () => mock.schedules(),
    saveNotificationSchedule: (...args: unknown[]) => mock.saveSchedule(...args),
    reportV2Definition: (key: string) => mock.definition(key),
    telegramSetup: (...args: unknown[]) => mock.telegram(...args),
    smtpSetupStatus: () => mock.smtpStatus(), smtpSetupSave: (...args: unknown[]) => mock.smtpSave(...args) } };
});
import { NotificationsPage } from "./notifications";

function fixture(): NotificationWorkspace {
  return { channels: [{ kind: "smtp", enabled: true, tls_mode: "starttls", secret_ref: "SLI_NOTIFY_SMTP_PASSWORD",
    state: "configured", revision: 3, updated_at: "2026-10-18T00:00:00Z", last_accepted_at: null, last_attempt_at: null,
    last_result_code: null, secret_status: null }],
  subscriptions: [{ id: "fixture-subscription", owner_user_id: 1, recipient_user_id: 2, channel: "smtp", enabled: true,
    revision: 4, updated_at: "2026-10-18T00:00:00Z" }],
  counts: { total: 401, accepted: 390, errors: 4, waiting: 3, other: 4, new_count: null },
  items: [{ id: "fixture-job", subscription_id: "fixture-subscription", object_id: "fixture-object", object_kind: "test_problem",
    object_severity: null, channel: "smtp", state: "retry", attempts: 2, result_code: "smtp_unavailable",
    created_at: "2026-10-18T00:00:00Z", updated_at: "2026-10-18T00:01:00Z", available_at: "2026-10-18T00:06:00Z", finding_id: null }],
  has_more: false, next_cursor: null, previous_login_at: null, can_configure: true };
}
function mount(client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })) {
  return render(<QueryClientProvider client={client}><OverlayProvider><NotificationsPage/></OverlayProvider></QueryClientProvider>);
}

it.each([
  ["en", "Close a problem when no new events for", "Never"],
  ["ru", "Закрывать проблему, если нет новых событий", "Не закрывать"],
] as const)("shows the server's default and saves days or disables closing in %s", async (locale, label, neverLabel) => {
  setLocale(locale);
  const key = "security.problem_autoclose_days";
  let value = "14";
  mock.list.mockResolvedValue({ ...fixture(), can_configure: false });
  vi.spyOn(api, "platformSettings").mockImplementation(async () => ({ items: [{ key, value, source: "database" }] } as Awaited<ReturnType<typeof api.platformSettings>>));
  const saveSetting = vi.spyOn(api, "updatePlatformSetting").mockImplementation(async (_key, next) => {
    value = next;
    return { item: { key, value } } as Awaited<ReturnType<typeof api.updatePlatformSetting>>;
  });
  const view = mount();
  const days = await screen.findByRole("spinbutton", { name: label });
  expect(days).toHaveProperty("value", "14");
  fireEvent.change(days, { target: { value: "366" } });
  const save = screen.getByRole("button", { name: t("operations.settings.save") });
  expect(save).toHaveProperty("disabled", true);
  fireEvent.change(days, { target: { value: "21" } });
  fireEvent.click(save);
  await waitFor(() => expect(saveSetting).toHaveBeenLastCalledWith(key, "21"));
  const never = screen.getByRole("checkbox", { name: neverLabel });
  await waitFor(() => expect(never).toHaveProperty("disabled", false));
  fireEvent.click(never);
  expect(days).toHaveProperty("disabled", true);
  fireEvent.click(save);
  await waitFor(() => expect(saveSetting).toHaveBeenLastCalledWith(key, "off"));
  view.unmount();
  mount();
  expect(await screen.findByRole("checkbox", { name: neverLabel })).toHaveProperty("checked", true);
});

function telegramFixture() {
  const data = fixture();
  data.channels = [{ ...data.channels[0], kind: "telegram" as const, tls_mode: "tls" as const,
    secret_ref: "SLI_NOTIFY_TELEGRAM_TOKEN", state: "not_configured" }];
  return data;
}

it("persists Telegram switch and proxy edits only after saving", async () => {
  const data = telegramFixture();
  data.channels[0].enabled = false;
  let proxy = "http://proxy.example.test:3128";
  mock.list.mockImplementation(async () => structuredClone(data));
  mock.update.mockImplementation(async (_kind, values) => { data.channels[0].enabled = values.enabled; });
  mock.telegram.mockImplementation(async (action: string, values?: { proxy_url: string }) => {
    if (action === "proxy") proxy = values!.proxy_url;
    return { secret_set: true, chat_bound: true, chat_name: "Fixture chat", proxy_url: proxy };
  });
  const view = mount();
  fireEvent.click(await screen.findByRole("button", { name: "Telegram" }));
  const panel = within(screen.getByRole("dialog", { name: "Telegram" }));
  const input = await panel.findByLabelText(t("notify.telegram.proxy"));
  const save = panel.getByRole("button", { name: t("notify.save") });
  expect(save).toHaveProperty("disabled", true);
  fireEvent.click(panel.getByRole("switch", { name: t("notify.enabled") }));
  fireEvent.change(input, { target: { value: "http://other.example.test:8080" } });
  expect(mock.update).not.toHaveBeenCalled();
  expect(mock.telegram.mock.calls.every(([action]) => action === "status")).toBe(true);
  fireEvent.click(save);
  await panel.findByText(/^Сохранено в /);
  view.unmount();
  mount();
  fireEvent.click(await screen.findByRole("button", { name: "Telegram" }));
  const reopened = within(screen.getByRole("dialog", { name: "Telegram" }));
  expect(await reopened.findByLabelText(t("notify.telegram.proxy"))).toHaveProperty("value", "http://other.example.test:8080");
  expect(reopened.getByRole("switch", { name: t("notify.enabled") })).toHaveProperty("checked", true);
});

it.each((["ru", "en"] as const).flatMap((locale) => (["503", "403", "malformed", "no_token"] as const).map((failure) => ({ locale, failure }))))(
  "blocks a retained discovered choice after $failure status and permits binding only after recovery in $locale", async ({ locale, failure }) => {
    const data = telegramFixture();
    data.channels[0].enabled = false;
    mock.list.mockResolvedValue(data);
    let failed = false;
    mock.telegram.mockImplementation(async (action: string) => {
      if (action === "chats") return { chats: [{ choice: "fixture-choice", name: "Fixture chat" }, { choice: "other-choice", name: "Other fixture" }] };
      if (action === "bind") return { secret_set: true, chat_name: "Fixture chat" };
      if (failed && failure === "503") throw new ApiResponseError(503, "telegram_setup_unavailable");
      if (failed && failure === "403") throw new ApiResponseError(403, "notification_channels_access_denied");
      if (failed && failure === "malformed") return { secret_set: true, chat_name: null };
      return { secret_set: !(failed && failure === "no_token"), chat_bound: false, chat_name: null };
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
    setLocale(locale); mount(client);
    fireEvent.click(await screen.findByRole("button", { name: "Telegram" }));
    const panel = screen.getByRole("dialog", { name: "Telegram" });
    const find = within(panel).getByRole("button", { name: t("notify.telegram.find") });
    await waitFor(() => expect(find).toHaveProperty("disabled", false));
    fireEvent.click(find);
    const choices = await within(panel).findByLabelText(t("notify.telegram.choose"), { selector: "button" });
    await chooseOption(choices, "fixture-choice");
    const save = within(panel).getByRole("button", { name: t("notify.save") });
    expect(save).toHaveProperty("disabled", false);
    failed = true;
    await act(async () => { await client.refetchQueries({ queryKey: ["telegram-setup"] }); });
    await waitFor(() => expect(find).toHaveProperty("disabled", true));
    // Retained discovery data must not authorize binding when status is no
    // longer confirmed, including a successful readback with no saved token.
    await act(async () => { fireEvent.click(save); });
    expect(mock.telegram.mock.calls.filter(([action]) => action === "bind")).toHaveLength(0);
    expect(save).toHaveProperty("disabled", true);
    expect(choices).toHaveProperty("disabled", true);
    fireEvent.click(choices);
    expect(screen.queryByRole("option")).toBeNull();
    expect(choices.textContent).toBe("Fixture chat");
    failed = false;
    await act(async () => { await client.refetchQueries({ queryKey: ["telegram-setup"] }); });
    await waitFor(() => expect(save).toHaveProperty("disabled", false));
    expect(choices).toHaveProperty("disabled", false);
    fireEvent.click(save);
    await waitFor(() => expect(mock.telegram.mock.calls.filter(([action]) => action === "bind")).toEqual([["bind", { choice: "fixture-choice" }]]));
  },
);

const setupErrors = [
  ["telegram_setup_invalid_token", "notify.telegram.error.invalidToken", 400],
  ["telegram_setup_network", "notify.telegram.error.network", 503],
  ["telegram_setup_tls", "notify.telegram.error.tls", 503],
  ["telegram_setup_timeout", "notify.telegram.error.timeout", 504],
  ["telegram_setup_unavailable", "notify.telegram.error.unavailable", 503],
  ["telegram_setup_provider_unavailable", "notify.telegram.error.provider", 503],
  ["telegram_setup_rate_limited", "notify.telegram.error.rateLimited", 429],
  ["telegram_setup_conflict", "notify.telegram.error.conflict", 409],
  ["telegram_setup_protocol", "notify.telegram.error.protocol", 502],
  ["telegram_setup_failed", "notify.telegram.error.failed", 400],
] as const;
it.each((["ru", "en"] as const).flatMap((locale) => setupErrors.map(([code, key, status]) => ({ locale, code, key, status }))))(
  "shows fixed $code setup failure without private details in $locale", async ({ locale, code, key, status }) => {
    mock.list.mockResolvedValue(telegramFixture());
    const privateText = "synthetic-private-token-recipient";
    mock.telegram.mockImplementation(async (action: string) => {
      if (action === "status") return { secret_set: false, chat_bound: false, chat_name: null };
      throw new ApiResponseError(status, code, privateText, { description: privateText });
    });
    setLocale(locale); mount();
    fireEvent.click(await screen.findByRole("button", { name: "Telegram" }));
    const panel = screen.getByRole("dialog", { name: "Telegram" });
    const field = await within(panel).findByLabelText(t("notify.telegram.token"));
    fireEvent.change(field, { target: { value: privateText } });
    fireEvent.click(within(panel).getByRole("button", { name: t("notify.save") }));
    expect(await within(panel).findByRole("alert")).toHaveProperty("textContent", t(key));
    expect(field).toHaveProperty("value", "");
    expect(panel.textContent).not.toContain(privateText);
    expect(within(panel).getByRole("switch", { name: t("notify.enabled") })).toHaveProperty("disabled", true);
  },
);

it.each(["ru", "en"] as const)("redacts unknown setup failures and explains token prerequisites in %s", async (locale) => {
  mock.list.mockResolvedValue(telegramFixture());
  mock.telegram.mockImplementation(async (action: string) => {
    if (action === "status") return { secret_set: false, chat_bound: false, chat_name: null };
    throw new ApiResponseError(500, "synthetic-private-code", "synthetic-private-token");
  });
  setLocale(locale); mount();
  fireEvent.click(await screen.findByRole("button", { name: "Telegram" }));
  const panel = screen.getByRole("dialog", { name: "Telegram" });
  const field = await within(panel).findByLabelText(t("notify.telegram.token"));
  const control = within(panel).getByRole("switch", { name: t("notify.enabled") });
  expect(document.getElementById(control.getAttribute("aria-describedby")!)).toHaveProperty("textContent", t("notify.telegram.needToken"));
  fireEvent.change(field, { target: { value: "synthetic-private-token" } });
  fireEvent.click(within(panel).getByRole("button", { name: t("notify.save") }));
  expect(await within(panel).findByRole("alert")).toHaveProperty("textContent", t("notify.telegram.error.unavailable"));
  expect(panel.textContent).not.toContain("synthetic-private");
});

it.each(["ru", "en"] as const)("preserves unavailable status despite cached prerequisites and a successful pending action in %s", async (locale) => {
  mock.list.mockResolvedValue(telegramFixture());
  let failStatus = false;
  let finishTest: (value: { job_id: string; state: string }) => void = () => undefined;
  mock.test.mockImplementation(() => new Promise((resolve) => { finishTest = resolve; }));
  mock.telegram.mockImplementation(async () => {
    if (failStatus) throw new ApiResponseError(503, "telegram_setup_unavailable", "synthetic-private");
    return { secret_set: true, chat_bound: true, chat_name: null };
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  setLocale(locale); mount(client);
  fireEvent.click(await screen.findByRole("button", { name: "Telegram" }));
  const panel = screen.getByRole("dialog", { name: "Telegram" });
  const control = within(panel).getByRole("switch", { name: t("notify.enabled") });
  await waitFor(() => expect(control).toHaveProperty("disabled", false));
  expect(panel.textContent).toContain(`${t("notify.destination")}: —`);
  fireEvent.click(within(panel).getByRole("button", { name: t("notify.sendTest") }));
  await waitFor(() => expect(mock.test).toHaveBeenCalledWith("telegram"));
  failStatus = true;
  await act(async () => { await client.refetchQueries({ queryKey: ["telegram-setup"] }); });
  expect(client.getQueryData(["telegram-setup"])).toEqual({ secret_set: true, chat_bound: true, chat_name: null });
  await act(async () => { finishTest({ job_id: "synthetic-job", state: "pending" }); });
  await waitFor(() => expect(control).toHaveProperty("disabled", true));
  expect(within(panel).getByRole("button", { name: t("notify.sendTest") })).toHaveProperty("disabled", true);
  expect(within(panel).getByRole("button", { name: t("notify.telegram.find") })).toHaveProperty("disabled", true);
  expect(within(panel).queryByText("Токен не задан")).toBeNull();
  expect(within(panel).queryByText("Чат не подключён")).toBeNull();
  expect((await within(panel).findAllByRole("alert")).map((node) => node.textContent)).toContain(t("notify.telegram.error.unavailable"));
});

it.each(["ru", "en"] as const)("retries status and gates binding independently from a display name in %s", async (locale) => {
  mock.list.mockResolvedValue(telegramFixture());
  let mode: "unavailable" | "unbound" | "bound" = "unavailable";
  mock.telegram.mockImplementation(async () => {
    if (mode === "unavailable") throw new ApiResponseError(503, "telegram_setup_unavailable");
    return { secret_set: true, chat_bound: mode === "bound", chat_name: null };
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  setLocale(locale); mount(client);
  fireEvent.click(await screen.findByRole("button", { name: "Telegram" }));
  const panel = screen.getByRole("dialog", { name: "Telegram" });
  await within(panel).findByRole("alert");
  mode = "unbound";
  fireEvent.click(within(panel).getByRole("button", { name: t("notify.telegram.retryStatus") }));
  expect(await within(panel).findByText(t("notify.telegram.needChat"))).toBeTruthy();
  const control = within(panel).getByRole("switch", { name: t("notify.enabled") });
  expect(control).toHaveProperty("disabled", true);
  mode = "bound";
  await act(async () => { await client.refetchQueries({ queryKey: ["telegram-setup"] }); });
  await waitFor(() => expect(control).toHaveProperty("disabled", false));
  expect(panel.textContent).toContain(`${t("notify.destination")}: —`);
  expect(within(panel).queryByRole("alert")).toBeNull();
  expect(mock.telegram.mock.calls.every(([action]) => action === "status")).toBe(true);
});

it.each(["ru", "en"] as const)("toggles with revisions and clears superseded conflict errors in %s", async (locale) => {
  const data = telegramFixture();
  mock.list.mockImplementation(async () => structuredClone(data));
  mock.telegram.mockResolvedValue({ secret_set: true, chat_bound: true, chat_name: null });
  let conflict = true;
  mock.update.mockImplementation(async (_kind: string, body: { enabled: boolean; revision: number }) => {
    if (conflict) { conflict = false; throw new ApiResponseError(409, "notification_channel_revision_conflict"); }
    expect(body.revision).toBe(data.channels[0].revision);
    data.channels[0].enabled = body.enabled; data.channels[0].revision++;
    return {};
  });
  setLocale(locale); mount();
  fireEvent.click(await screen.findByRole("button", { name: "Telegram" }));
  const panel = screen.getByRole("dialog", { name: "Telegram" });
  const control = within(panel).getByRole("switch", { name: t("notify.enabled") });
  await waitFor(() => expect(control).toHaveProperty("disabled", false));
  fireEvent.click(control);
  const save = within(panel).getByRole("button", { name: t("notify.save") });
  fireEvent.click(save);
  const confirmation = screen.getByRole("dialog", { name: t("notify.confirmDisable", { name: "Telegram" }) });
  fireEvent.click(within(confirmation).getByRole("button", { name: t("notify.cancel") }));
  expect(mock.update).not.toHaveBeenCalled();
  expect(screen.queryByRole("button", { name: t("notify.confirm") })).toBeNull();
  fireEvent.click(save);
  fireEvent.click(screen.getByRole("button", { name: t("notify.confirm") }));
  expect(await within(panel).findByRole("alert")).toHaveProperty("textContent", t("notify.conflict"));
  await waitFor(() => expect(save).toHaveProperty("disabled", false));
  fireEvent.click(save);
  fireEvent.click(screen.getByRole("button", { name: t("notify.confirm") }));
  await waitFor(() => {
    expect(control).toHaveProperty("disabled", false);
    expect(control).toHaveProperty("checked", false);
    expect(save).toHaveProperty("disabled", true);
  });
  expect(within(panel).queryByRole("alert")).toBeNull();
  await waitFor(() => expect(control).toHaveProperty("disabled", false));
  fireEvent.click(control);
  fireEvent.click(save);
  await waitFor(() => {
    expect(mock.update).toHaveBeenCalledTimes(3);
    expect(control).toHaveProperty("checked", true);
    expect(control).toHaveProperty("disabled", false);
  });
  expect(mock.update.mock.calls.map(([, body]) => body)).toEqual([
    { enabled: false, tls_mode: "tls", secret_ref: "SLI_NOTIFY_TELEGRAM_TOKEN", revision: 3 },
    { enabled: false, tls_mode: "tls", secret_ref: "SLI_NOTIFY_TELEGRAM_TOKEN", revision: 3 },
    { enabled: true, tls_mode: "tls", secret_ref: "SLI_NOTIFY_TELEGRAM_TOKEN", revision: 4 },
  ]);
});

it.each(["ru", "en"] as const)("does not turn unavailable Telegram status into absent credentials in %s", async (locale) => {
  const data = fixture();
  data.channels = [{ ...data.channels[0], kind: "telegram", enabled: true, tls_mode: "tls", secret_ref: "SLI_NOTIFY_TELEGRAM_TOKEN" }];
  mock.list.mockResolvedValue(data);
  mock.telegram.mockRejectedValue(new ApiResponseError(503, "telegram_setup_network", "synthetic-private-error"));
  setLocale(locale); mount();
  await screen.findByRole("button", { name: "Telegram" });
  await waitFor(() => expect(mock.telegram).toHaveBeenCalledWith("status"));
  expect(screen.queryByText("Токен не задан")).toBeNull();
  expect(screen.queryByText("Чат не подключён")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Telegram" }));
  const panel = screen.getByRole("dialog", { name: "Telegram" });
  await within(panel).findByRole("alert");
  expect(within(panel).getByRole("switch", { name: t("notify.enabled") })).toHaveProperty("disabled", true);
  expect(panel.textContent).not.toContain("synthetic-private-error");
});

it.each((["ru", "en"] as const).flatMap((locale) => (["loading", "denied", "malformed"] as const).map((state) => ({ locale, state }))))(
  "keeps $state Telegram status distinct from absent setup in $locale", async ({ locale, state }) => {
    mock.list.mockResolvedValue(telegramFixture());
    mock.telegram.mockImplementation(async () => {
      if (state === "loading") return new Promise(() => undefined);
      if (state === "denied") throw new ApiResponseError(403, "notification_channels_access_denied", "synthetic-private");
      return { secret_set: true, chat_name: "synthetic-private" }; // Missing required binding boolean.
    });
    setLocale(locale); mount();
    fireEvent.click(await screen.findByRole("button", { name: "Telegram" }));
    const panel = screen.getByRole("dialog", { name: "Telegram" });
    const label = t(state === "loading" ? "notify.telegram.statusLoading" : state === "denied" ? "notify.denied" : "notify.telegram.statusUnavailable");
    await waitFor(() => expect(within(panel).getAllByText(label).length).toBeGreaterThan(0));
    expect(within(panel).getByRole("switch", { name: t("notify.enabled") })).toHaveProperty("disabled", true);
    expect(within(panel).queryByLabelText(t("notify.telegram.token"))).toBeNull();
    expect(screen.queryByText("Токен не задан")).toBeNull();
    expect(screen.queryByText("Чат не подключён")).toBeNull();
    expect(panel.textContent).not.toContain("synthetic-private");
  },
);

it.each(["ru", "en"] as const)("connects Telegram and waits for worker acceptance in %s", async (locale) => {
  const data = fixture();
  data.channels = [{ ...data.channels[0], kind: "telegram", enabled: false, tls_mode: "tls", secret_ref: "SLI_NOTIFY_TELEGRAM_TOKEN" }];
  mock.list.mockImplementation(async () => structuredClone(data));
  let secret = false;
  let chat: string | null = null;
  let sent = false;
  mock.test.mockImplementation(async () => { sent = true; data.items = [{ ...data.items[0], id: "fixture-test", channel: "telegram", state: "accepted", result_code: "accepted", updated_at: "2026-11-14T15:41:00Z" }]; return { job_id: "fixture-test", state: "pending" }; });
  mock.telegram.mockImplementation(async (action: string) => {
    if (action === "token") { secret = true; return { secret_set: true, bot_name: "Fixture bot" }; }
    if (action === "chats") return { chats: [{ choice: "fixture-choice", name: "Fixture chat" }] };
    if (action === "bind") { chat = "Fixture chat"; data.channels[0].enabled = true; return { chat_name: chat, secret_set: true }; }
    return { secret_set: secret, chat_bound: !!chat, chat_name: chat, test_job_id: sent ? "fixture-test" : null, test_state: sent ? "accepted" : null };
  });
  setLocale(locale); mount();
  fireEvent.click(await screen.findByRole("button", { name: "Telegram" }));
  const panel = screen.getByRole("dialog", { name: "Telegram" });
  expect(within(panel).queryByText("Нет данных")).toBeNull();
  expect(within(panel).getByRole("switch", { name: t("notify.enabled") })).toHaveProperty("disabled", true);
  const token = crypto.randomUUID();
  const field = within(panel).getByLabelText(t("notify.telegram.token"));
  fireEvent.change(field, { target: { value: token } });
  fireEvent.click(within(panel).getByRole("button", { name: t("notify.save") }));
  await screen.findByText(t("notify.telegram.bot", { name: "Fixture bot" }));
  expect(panel.textContent).not.toContain(token);
  expect(within(panel).queryByLabelText(t("notify.telegram.token"))).toBeNull();
  expect(within(panel).getByRole("button", { name: t("notify.telegram.change") })).toBeTruthy();
  fireEvent.click(within(panel).getByRole("button", { name: t("notify.telegram.find") }));
  const choices = await within(panel).findByLabelText(t("notify.telegram.choose"), { selector: "button" });
  await chooseOption(choices, "fixture-choice");
  fireEvent.click(within(panel).getByRole("button", { name: t("notify.save") }));
  await waitFor(() => expect(within(panel).getByRole("button", { name: t("notify.sendTest") })).toHaveProperty("disabled", false));
  fireEvent.click(within(panel).getByRole("button", { name: t("notify.sendTest") }));
  await within(panel).findByText(t("notify.deliveredAt", { time: "22:41" }), {}, { timeout: 4000 });
  expect(mock.telegram).toHaveBeenCalledWith("token", { token, proxy_url: "" });
  expect(mock.telegram).toHaveBeenCalledWith("bind", { choice: "fixture-choice" });
});

beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  vi.spyOn(api, "platformSettings").mockResolvedValue({ items: [] });
  vi.spyOn(api, "domains").mockResolvedValue({ items: [] });
  vi.stubGlobal("fetch", vi.fn(async () => Response.json({ catalog: [], subtypes: [], items: [{
    id: "one", revision: 3, options: { name: "On call", object_kind: "semantic_finding", enabled: true, minimum_severity: "high",
      recipients: [{ channel: "smtp", recipient_user_id: 2 }], kinds: [], categories: [], domains: [], subtypes: [], objects: [],
      schedule: "always", outside: "digest", digest_time: "09:00" },
  }] })));
  mock.list.mockResolvedValue(fixture()); mock.update.mockResolvedValue({}); mock.save.mockResolvedValue({});
  mock.test.mockResolvedValue({ job_id: fixture().items[0].id, state: "pending" });
  mock.telegram.mockResolvedValue({ secret_set: false, chat_bound: false, chat_name: null });
  mock.smtpStatus.mockResolvedValue({ host: "mail.example.test", port: 587, username: "fixture-login", sender: "sender@example.test",
    secret_set: true, self_user_id: 2, needs_save: false, recipients: [{ user_id: 2, mailbox: "recipient@example.test" }], revision: 3, tls_mode: "starttls", enabled: true });
  mock.smtpSave.mockResolvedValue({});
  mock.bootstrap.mockResolvedValue({ principal: { id: 2, role: "admin", type: "session" }, effective_role: "admin" });
  window.history.replaceState({}, "", "/app/notifications?tab=channels");
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); setLocale("ru"); vi.restoreAllMocks(); vi.clearAllMocks(); });

it.each(["en", "ru"] as const)("saves syslog and webhook channels and keeps the secret out of the form (%s)", async locale => {
  setLocale(locale);
  const data = fixture();
  for (const kind of ["syslog", "webhook"] as const)
    data.channels.push({ ...data.channels[0], kind, enabled: false, tls_mode: "tls", minimum_severity: "low", state: "not_configured" });
  mock.list.mockResolvedValue(data);
  vi.spyOn(api, "outboundStatus").mockImplementation(async kind =>
    kind === "syslog" ? { host: "", port: 6514 } : { url: "", secret_set: false });
  const save = vi.spyOn(api, "outboundSave").mockResolvedValue({ revision: 4 });
  mount();
  fireEvent.click(await screen.findByText("Syslog"));
  const host = await screen.findByLabelText(t("notify.outbound.host"));
  fireEvent.change(host, { target: { value: "logs.example.test" } });
  expect(screen.getByLabelText(t("notify.smtp.port"))).toHaveProperty("value", "6514");
  await chooseOption(screen.getByLabelText(t("notify.outbound.transport"), { selector: "button" }), "udp");
  await chooseOption(screen.getByLabelText(t("notify.severityFrom"), { selector: "button" }), "high");
  fireEvent.click(screen.getByRole("checkbox", { name: t("notify.enabled") }));
  fireEvent.click(screen.getByRole("button", { name: t("notify.save") }));
  await waitFor(() => expect(save).toHaveBeenCalledWith("syslog", { revision: 3, enabled: true, minimum_severity: "high",
    host: "logs.example.test", port: 514, tls_mode: "udp" }));
  fireEvent.click(screen.getByRole("button", { name: t("notify.cancel") }));
  fireEvent.click(await screen.findByText(t("reports.v2.notifications.channels.columns.kind.labels.webhook")));
  const url = await screen.findByLabelText(t("notify.outbound.url"));
  fireEvent.change(url, { target: { value: "http://example.test/hook" } });
  expect(screen.getByRole("button", { name: t("notify.save") })).toHaveProperty("disabled", true);
  fireEvent.change(url, { target: { value: "https://example.test/hook" } });
  const secret = screen.getByLabelText(t("notify.outbound.secret"));
  fireEvent.change(secret, { target: { value: "synthetic-only" } });
  fireEvent.click(screen.getByRole("checkbox", { name: t("notify.enabled") }));
  fireEvent.click(screen.getByRole("button", { name: t("notify.save") }));
  await waitFor(() => expect(save).toHaveBeenCalledWith("webhook", { revision: 3, enabled: true, minimum_severity: "low",
    url: "https://example.test/hook", secret: "synthetic-only", clear_secret: false }));
  expect(secret).toHaveProperty("value", "");
  expect(screen.getByRole("button", { name: t("notify.sendTest") })).toBeTruthy();
});

it.each(["ru", "en"] as const)("shows email configuration before the first delivery (%s)", async (locale) => {
  setLocale(locale); mount();
  expect(await screen.findByText(t("notify.configured"))).toBeTruthy();
  const table = screen.getByRole("table");
  const last = within(table).getByRole("columnheader", { name: t("notify.lastDelivery") }) as HTMLTableCellElement;
  expect(table.querySelector("tbody tr")?.children[last.cellIndex].textContent).toBe("—");
  expect(screen.queryByRole("columnheader", { name: t("notify.destination") })).toBeNull();
});

it.each(["ru", "en"] as const)("offers configuration for an unconfigured email channel (%s)", async (locale) => {
  setLocale(locale);
  const data = fixture();
  data.channels[0].state = "not_configured";
  mock.list.mockResolvedValue(data);
  mock.smtpStatus.mockResolvedValue({ host: "", port: 587, username: "", sender: "", secret_set: false,
    needs_save: true, recipients: [{ user_id: 2, mailbox: "" }], self_user_id: 2, revision: 3, enabled: true, tls_mode: "starttls" });
  mount();
  expect(await screen.findByText(t("notify.disconnected"))).toBeTruthy();
  const row = screen.getByRole("button", { name: t("reports.v2.notifications.channels.columns.kind.labels.smtp") }).closest("tr")!;
  const configure = await within(row).findByRole("button", { name: t("notify.edit") });
  fireEvent.click(configure);
  expect(await screen.findByRole("dialog")).toBeTruthy();
});

it("does not infer email configuration from an old successful delivery when status is unavailable", async () => {
  const data = fixture();
  data.channels[0].state = "not_configured";
  data.channels[0].last_accepted_at = "2026-10-24T12:00:00Z";
  mock.list.mockResolvedValue(data);
  mock.smtpStatus.mockRejectedValue(new ApiResponseError(503, "smtp_setup_unavailable"));
  mount();
  const row = (await screen.findByRole("button", { name: "Почта" })).closest("tr")!;
  await waitFor(() => expect(mock.smtpStatus).toHaveBeenCalled());
  expect(within(row).queryByText(t("notify.accepted"))).toBeNull();
  expect(within(row).queryByText(t("notify.configured"))).toBeNull();
  expect(within(row).getByText(t("notify.disconnected"))).toBeTruthy();
});

it("keeps the confirmed Telegram status and accepted time when setup cannot be read", async () => {
  const data = telegramFixture();
  data.channels[0].state = "configured";
  data.channels[0].last_accepted_at = "2026-10-24T12:00:00Z";
  mock.list.mockResolvedValue(data);
  mock.telegram.mockRejectedValue(new ApiResponseError(503, "telegram_setup_unavailable"));
  mount();
  const row = (await screen.findByRole("button", { name: "Telegram" })).closest("tr")!;
  expect(within(row).getByText(t("notify.configured"))).toBeTruthy();
  expect(within(row).getByText(/24\.10\.2026/)).toBeTruthy();
});

it("keeps the channel list readable when SMTP settings are malformed", async () => {
  mock.smtpStatus.mockResolvedValue({ host: "mail.example.test", sender: "sender@example.test", secret_set: true, needs_save: false });
  mount();
  const table = await screen.findByRole("table", { name: t("notify.channels") });
  await waitFor(() => expect(mock.smtpStatus).toHaveBeenCalled());
  expect(within(table).getByText(t("notify.configured"))).toBeTruthy();
  fireEvent.click(within(table).getByRole("button", { name: t("notify.edit") }));
  const panel = screen.getByRole("dialog");
  expect(await within(panel).findByRole("alert")).toBeTruthy();
  expect(within(panel).queryByLabelText(t("notify.smtp.password"))).toBeNull();
});

it.each(["ru", "en"] as const)("opens editable SMTP settings from the existing registry in %s", async (locale) => {
  setLocale(locale); mount();
  await screen.findByRole("tab", { name: t("notify.channels") });
  expect(screen.queryByText("Нет данных")).toBeNull();
  expect(screen.queryByText(/SLI_NOTIFY_SMTP_PASSWORD/)).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: t("notify.edit") }));
  const host = await screen.findByLabelText(t("notify.smtp.host"));
  const panel = screen.getByRole("dialog");
  expect(panel.contains(host)).toBe(true);
  expect(panel.isConnected).toBe(true);
  expect((within(panel).getByLabelText(t("notify.smtp.password")) as HTMLInputElement).value).toBe("");
  expect(panel.textContent).not.toContain("••");
  await chooseOption(within(panel).getByLabelText(t("notify.tls"), { selector: "button" }), "tls");
  fireEvent.click(within(panel).getByRole("button", { name: t("notify.save") }));
  await waitFor(() => expect(mock.smtpSave).toHaveBeenCalledWith({
    host: "mail.example.test", port: 587, username: "fixture-login", sender: "sender@example.test", password: "",
    recipients: [{ user_id: 2, mailbox: "recipient@example.test" }], enabled: true, tls_mode: "tls", revision: 3,
  }));
});

it.each(["ru", "en"] as const)("keeps the mockup sections and both channel settings reachable in %s", async (locale) => {
  const data = fixture();
  data.channels.push({ ...data.channels[0], kind: "telegram", tls_mode: "tls", secret_ref: "SLI_NOTIFY_TELEGRAM_TOKEN" });
  mock.list.mockResolvedValue(data);
  setLocale(locale); mount();
  await screen.findByRole("tab", { name: t("notify.channels") });
  expect(screen.getByRole("tab", { name: t("notify.templates") })).toBeTruthy();
  const channels = screen.getByRole("table", { name: t("notify.channels") });
  expect(within(channels).getByRole("button", { name: t("reports.v2.notifications.channels.columns.kind.labels.smtp") })).toBeTruthy();
  fireEvent.click(within(channels).getByRole("button", { name: "Telegram" }));
  const editor = screen.getByRole("dialog", { name: "Telegram" });
  expect(within(editor).getByLabelText(t("notify.enabled"))).toBeTruthy();
  expect(within(editor).getByRole("switch", { name: t("notify.enabled") })).toBeTruthy();
  expect(within(editor).getByLabelText(t("notify.telegram.token"))).toHaveProperty("type", "password");
  fireEvent.click(within(editor).getByRole("button", { name: t("notify.cancel") }));
  fireEvent.click(screen.getByRole("tab", { name: t("notify.rules") }));
  expect(await screen.findByRole("button", { name: t("notify.addRule") })).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: t("notify.journal") }));
  expect(screen.getByLabelText(t("notify.period"))).toBeTruthy();
  expect(screen.getByRole("cell", { name: t("notify.testProblem") })).toBeTruthy();
});

it("shows a denial instead of cached rows or zero counts", async () => {
  mock.list.mockRejectedValue(new ApiResponseError(403)); mount();
  await screen.findByText(t("notify.denied"));
  expect(screen.queryByRole("table")).toBeNull();
});

it("names a notification loading failure in a plain retry line", async () => {
  mock.list.mockRejectedValueOnce(new ApiResponseError(500));
  const { container } = mount();
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("Не удалось загрузить оповещения");
  expect(container.querySelector(".sli-ds-state")).toBeNull();
  fireEvent.click(within(alert).getByRole("button", { name: t("state.retry") }));
  expect(await screen.findByRole("table", { name: t("notify.channels") })).toBeTruthy();
});

it("keeps delivery actions disabled without the configuration grant and never loads removed schedules", async () => {
  const data = fixture(); data.can_configure = false; mock.list.mockResolvedValue(data);
  mount();
  expect(await screen.findByRole("button", { name: t("notify.test") })).toHaveProperty("disabled", true);
  fireEvent.click(screen.getByRole("tab", { name: t("notify.rules") }));
  expect(await screen.findByRole("button", { name: t("notify.addRule") })).toHaveProperty("disabled", true);
  expect(screen.getByRole("tabpanel").textContent).not.toMatch(/Подписки на отчёты|Нет данных|недоступн/);
  expect(screen.getByRole("switch")).toHaveProperty("disabled", true);
  fireEvent.click(screen.getByText("On call"));
  const panel = screen.getByRole("dialog");
  expect(within(panel).getByRole("button", { name: t("notify.save") })).toHaveProperty("disabled", true);
  expect(within(panel).getByLabelText(t("notify.name"))).toHaveProperty("disabled", true);
  expect(mock.test).not.toHaveBeenCalled(); expect(mock.save).not.toHaveBeenCalled();
  expect(mock.schedules).not.toHaveBeenCalled(); expect(mock.saveSchedule).not.toHaveBeenCalled();
});

it("localizes the migrated rule in the delivery journal", async () => {
  const data = fixture();
  Object.assign(data.items[0], { migrated: true, rule_name: "Security problems · syslog" });
  mock.list.mockResolvedValue(data);
  setLocale("ru"); mount();
  fireEvent.click(await screen.findByRole("tab", { name: t("notify.journal") }));
  expect(screen.getByRole("cell", { name: "Проблемы безопасности · Syslog" })).toBeTruthy();
});

it("keeps aggregate counts, safe reasons and a delivery drawer", async () => {
  const data = fixture();
  Object.assign(data.items[0], { rule_name: "Original rule" });
  mock.list.mockResolvedValue(data);
  mount(); await screen.findByRole("tab", { name: t("notify.journal") });
  fireEvent.click(screen.getByRole("tab", { name: t("notify.journal") }));
  expect(screen.getByRole("cell", { name: "Original rule" })).toBeTruthy();
  expect(screen.getByRole("button", { name: `${t("notify.all")} 401` })).toBeTruthy();
  expect(screen.getByText(t("reports.v2.notifications.deliveries.columns.result_code.labels.smtp_unavailable"))).toBeTruthy();
  expect(screen.queryByText(/Новых с прошлого входа/)).toBeNull();
  fireEvent.click(screen.getByRole("cell", { name: t("notify.testProblem") }).closest("tr")!);
  expect(screen.getByRole("dialog").textContent).toContain(t("notify.repeats"));
  expect(screen.getByRole("dialog").textContent).toContain("1");
});

it("names the delivered problem and links its drawer to the exact problem", async () => {
  window.history.replaceState({}, "", "/app/notifications?tab=journal");
  const data = fixture();
  const title = "Critical · Password guessing · synthetic-user · 192.0.2.1";
  data.items = [{ ...data.items[0], object_kind: "semantic_finding", finding_id: 42, problem_title: title }];
  mock.list.mockResolvedValue(data);
  mount();
  fireEvent.keyDown((await screen.findByRole("cell", { name: title })).closest("tr")!, { key: "Enter" });
  expect(screen.getByRole("dialog", { name: title })).toBeTruthy();
  expect(screen.getByRole("link", { name: t("notify.openProblem") }).getAttribute("href"))
    .toBe("/app/report/security.problems?id=42");
});

it("shows the server's occurrence count and opens the original delivery records", async () => {
  window.history.replaceState({}, "", "/app/notifications?tab=journal");
  const data = fixture();
  const first = { ...data.items[0], id: "fixture-first", created_at: "2026-10-17T22:00:00Z" };
  const last = { ...data.items[0], occurrence_count: 2, first_at: first.created_at };
  mock.list.mockImplementation(async (params: URLSearchParams) => ({ ...data,
    items: params.has("group_id") ? [data.items[0], first] : [last],
  }));
  mount();
  const table = await screen.findByRole("table", { name: t("notify.journal") });
  expect(within(table).getByRole("cell", { name: "×2" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Доставлено 390" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Не отправлено 4" })).toBeTruthy();
  expect(within(table).getByRole("cell", { name: "18.10.2026, 05:00" })).toBeTruthy();
  fireEvent.click(within(table).getByRole("cell", { name: t("notify.testProblem") }).closest("tr")!);
  const dialog = screen.getByRole("dialog");
  expect(await within(dialog).findByRole("button", { name: "18.10.2026, 05:00" })).toBeTruthy();
  expect(mock.list.mock.calls.some(([params]) => params.get("group_id") === last.id)).toBe(true);
});

it("requests server filters and never treats a page length as the total", async () => {
  mount(); await screen.findByRole("tab", { name: t("notify.journal") });
  fireEvent.click(screen.getByRole("tab", { name: t("notify.journal") }));
  fireEvent.click(screen.getByRole("button", { name: `${t("notify.errors")} 4` }));
  await waitFor(() => expect(mock.list.mock.calls.at(-1)?.[0].get("status")).toBe("errors"));
  await chooseOption(await screen.findByLabelText(t("notify.period"), { selector: "button" }), "30");
  await waitFor(() => expect(mock.list.mock.calls.at(-1)?.[0].get("days")).toBe("30"));
});

it.each(["telegram", "smtp"] as const)("retries %s severity against the refreshed minimum after a conflict", async kind => {
  const data = kind === "smtp" ? fixture() : telegramFixture();
  data.channels[0].minimum_severity = "high";
  mock.list.mockImplementation(async () => structuredClone(data));
  mock.update.mockImplementationOnce(async () => {
    data.channels[0].minimum_severity = "medium";
    throw new ApiResponseError(409, "notification_channel_revision_conflict");
  }).mockImplementation(async () => { data.channels[0].minimum_severity = "critical"; });
  mount();
  fireEvent.click(await screen.findByRole("button", { name: t("notify.edit") }));
  const severity = () => screen.getByLabelText(t("notify.severityFrom"), { selector: "button" });
  const save = () => within(screen.getByRole("dialog")).getByRole("button", { name: t("notify.save") });
  await waitFor(() => expect(severity()).toHaveProperty("disabled", false));
  expect(severity().textContent).toContain(t("shell.severity.high"));
  await chooseOption(severity(), "critical");
  fireEvent.click(save());
  await screen.findByText(kind === "smtp" ? t("pluginPage.saveFailed", { label: t("notify.minimumSeverity") }) : t("notify.conflict"));
  expect(mock.update).toHaveBeenNthCalledWith(1, kind, expect.objectContaining({
    minimum_severity: "critical", previous_minimum_severity: "high"
  }));
  await waitFor(() => expect(save()).toHaveProperty("disabled", false));
  expect(severity().textContent).toContain(t("shell.severity.critical"));
  fireEvent.click(save());
  await waitFor(() => expect(mock.update).toHaveBeenNthCalledWith(2, kind, expect.objectContaining({
    minimum_severity: "critical", previous_minimum_severity: "medium"
  })));
  await waitFor(() => {
    expect(severity()).toHaveProperty("disabled", false);
    expect(severity().textContent).toContain(t("shell.severity.critical"));
    expect(save()).toHaveProperty("disabled", true);
  });
});

it.each(["telegram", "smtp"] as const)("saves the minimum in the %s dialog without changing the binding", async kind => {
  const data = kind === "smtp" ? fixture() : telegramFixture();
  if (kind === "smtp") mock.smtpStatus.mockResolvedValue({ ...await mock.smtpStatus(), secret_set: false });
  data.channels[0].minimum_severity = "medium";
  mock.list.mockImplementation(async () => structuredClone(data));
  mock.update.mockImplementation(async () => { data.channels[0].minimum_severity = "critical"; });
  mount();
  fireEvent.click(await screen.findByRole("button", { name: t("notify.edit") }));
  const threshold = await screen.findByLabelText(t("notify.severityFrom"), { selector: "button" });
  const dialog = within(screen.getByRole("dialog"));
  await waitFor(() => expect(threshold).toHaveProperty("disabled", false));
  expect(threshold.textContent).toContain(t("shell.severity.medium"));
  await chooseOption(threshold, "critical");
  expect(mock.update).not.toHaveBeenCalled();
  fireEvent.click(dialog.getByRole("button", { name: t("notify.save") }));
  await waitFor(() => expect(mock.update).toHaveBeenCalledWith(kind, expect.objectContaining({
    minimum_severity: "critical", previous_minimum_severity: "medium", revision: 3
  })));
  await waitFor(() => {
    // SMTP remounts the form after refreshing its saved settings.
    const savedThreshold = screen.getByLabelText(t("notify.severityFrom"), { selector: "button" });
    expect(savedThreshold).toHaveProperty("disabled", false);
    expect(savedThreshold.textContent).toContain(t("shell.severity.critical"));
  });
  expect(mock.save).not.toHaveBeenCalled();
  expect(mock.smtpSave).not.toHaveBeenCalled();
});

it("retries a failed email test on the same channel", async () => {
  mock.test.mockRejectedValue(new ApiResponseError(503));
  mount(); await screen.findByRole("button", { name: t("notify.test") });
  fireEvent.click(screen.getByRole("button", { name: t("notify.test") }));
  await screen.findByLabelText(t("notify.smtp.host"));
  fireEvent.click(screen.getByRole("button", { name: t("notify.sendTest") }));
  await screen.findByText(t("notify.testFailed", { channel: t("notify.smtp.title") }));
  fireEvent.click(screen.getByRole("button", { name: t("notify.sendTest") }));
  await waitFor(() => expect(mock.test).toHaveBeenCalledTimes(2));
  expect(mock.test.mock.calls).toEqual([["smtp"], ["smtp"]]);
});


it.each(["ru", "en"] as const)("explains history suppression and pipeline delay without a channel failure in %s", async (locale) => {
  setLocale(locale);
  window.history.replaceState({}, "", "/app/notifications?tab=journal");
  const data = fixture();
  data.channels[0].last_result_code = "historical_replay";
  data.items = [
    { ...data.items[0], id: "fixture-history", state: "cancelled", attempts: 0, result_code: "historical_replay", delivery_reason: "historical_replay", delay_minutes: 0 },
    { ...data.items[0], id: "fixture-import", state: "cancelled", attempts: 0, result_code: "history_import", delivery_reason: "history_import", delay_minutes: 0 },
    { ...data.items[0], id: "fixture-delayed", state: "accepted", result_code: "accepted", delivery_reason: "pipeline_delay", delay_minutes: 120 },
  ];
  mock.list.mockResolvedValue(data);
  const view = mount();
  expect(await screen.findByText(t("reports.v2.notifications.deliveries.columns.result_code.labels.historical_replay"))).toBeTruthy();
  expect(screen.getByText(t("reports.v2.notifications.deliveries.columns.result_code.labels.history_import"))).toBeTruthy();
  fireEvent.click(screen.getByText(t("reports.v2.notifications.deliveries.columns.state.labels.accepted")).closest("tr")!);
  expect(screen.getByText(t("notifications.delivery.delayed", { minutes: 120 }))).toBeTruthy();
  expect(view.container.querySelector('[role="alert"]')).toBeNull();
  expect(view.container.querySelector(".sli-ds-callout")).toBeNull();
});

it.each(["ru", "en"] as const)("passes the visible saved proxy through token verification in %s", async (locale) => {
  mock.list.mockResolvedValue(telegramFixture());
  mock.telegram.mockImplementation(async (action: string) => action === "status"
    ? { secret_set: false, chat_bound: false, proxy_url: "http://proxy.example.test:3128" }
    : { secret_set: true, chat_bound: false });
  setLocale(locale); mount();
  fireEvent.click(await screen.findByRole("button", { name: "Telegram" }));
  const panel = screen.getByRole("dialog", { name: "Telegram" });
  const label = locale === "ru" ? "Прокси для Telegram (необязательно)" : "Telegram proxy (optional)";
  const field = await within(panel).findByLabelText(label);
  expect(field).toHaveProperty("value", "http://proxy.example.test:3128");
  fireEvent.change(field, { target: { value: "http://other.example.test:8080" } });
  fireEvent.change(within(panel).getByLabelText(t("notify.telegram.token")), { target: { value: "synthetic-token" } });
  fireEvent.click(within(panel).getByRole("button", { name: t("notify.save") }));
  await waitFor(() => expect(mock.telegram).toHaveBeenCalledWith("token", { token: "synthetic-token", proxy_url: "http://other.example.test:8080" }));
});

it.each([undefined, "http://proxy.example.test:3128"])("clears proxy explicitly for direct verification from %s", async (savedProxy) => {
  mock.list.mockResolvedValue(telegramFixture());
  mock.telegram.mockResolvedValue({ secret_set: false, chat_bound: false, proxy_url: savedProxy });
  mount();
  fireEvent.click(await screen.findByRole("button", { name: "Telegram" }));
  const panel = screen.getByRole("dialog", { name: "Telegram" });
  const field = await within(panel).findByLabelText("Прокси для Telegram (необязательно)");
  expect(field).toHaveProperty("value", savedProxy ?? "");
  fireEvent.change(field, { target: { value: "" } });
  fireEvent.change(within(panel).getByLabelText(t("notify.telegram.token")), { target: { value: "synthetic-token" } });
  fireEvent.click(within(panel).getByRole("button", { name: t("notify.save") }));
  await waitFor(() => expect(mock.telegram).toHaveBeenCalledWith("token", { token: "synthetic-token", proxy_url: "" }));
});
it("keeps journal day and timestamp in the selected zone across midnight", async () => {
  window.history.replaceState({}, "", "/app/notifications?tab=journal");
  const data = fixture();
  data.items[0].created_at = "2026-10-18T23:05:00Z";
  mock.list.mockResolvedValue(data);
  // The application context defaults to Asia/Novosibirsk, not the browser zone.
  mount();
  expect(await screen.findByRole("table", { name: t("notify.journal") })).toBeTruthy();
  expect(screen.getAllByText("19.10.2026, 06:05").length).toBeGreaterThan(0);
});

it("refreshes the workspace after sending a test email from the SMTP panel", async () => {
  const item = { id: "fixture-test", channel: "smtp", state: "pending", result_code: null, updated_at: "2026-11-14T15:41:00Z" };
  mock.test.mockResolvedValue({ job_id: item.id, state: item.state });
  mount();
  fireEvent.click(await screen.findByRole("button", { name: t("notify.test") }));
  await screen.findByLabelText(t("notify.smtp.host"));
  const before = mock.list.mock.calls.length;
  fireEvent.click(screen.getByRole("button", { name: t("notify.sendTest") }));
  await waitFor(() => expect(mock.list.mock.calls.length).toBeGreaterThan(before));
});



it.each(["en", "ru"] as const)("filters retry errors and shows completion in the group and occurrences (%s)", async locale => {
  setLocale(locale);
  window.history.replaceState({}, "", "/app/notifications?tab=journal");
  const data = fixture();
  data.items[0].last_attempt_at = "2026-10-18T23:17:00Z";
  const head = { ...data.items[0], occurrence_count: 2 };
  mock.list.mockImplementation(async (params: URLSearchParams) => ({ ...data,
    items: params.has("group_id") ? [data.items[0], { ...data.items[0], id: "older", last_attempt_at: null }] : [head],
  }));
  mount();
  fireEvent.click(await screen.findByRole("button", { name: t("notify.errors") + " 4" }));
  const label = t("reports.v2.notifications.deliveries.columns.result_code.labels.smtp_unavailable");
  const result = await screen.findByText(new RegExp(label + ".*6:17"));
  fireEvent.click(result.closest("tr")!);
  const drawer = within(screen.getByRole("dialog"));
  expect(await drawer.findByText(new RegExp(label + ".*6:17"))).toBeTruthy();
  expect(mock.list.mock.calls.some(([p]) => p.get("group_id") === head.id && p.get("status") === "errors")).toBe(true);
  expect(within(drawer.getByRole("table")).getByText(label)).toBeTruthy();
});

it("T67: keeps collapsed repeat drawer dates on one line and allows result cell wrapping", async () => {
  setLocale("ru");
  window.history.replaceState({}, "", "/app/notifications?tab=journal");
  const data = fixture();
  data.items[0].last_attempt_at = "2026-10-18T23:17:00Z";
  const head = { ...data.items[0], occurrence_count: 2 };
  mock.list.mockImplementation(async (params: URLSearchParams) => ({ ...data,
    items: params.has("group_id") ? [data.items[0], { ...data.items[0], id: "older", last_attempt_at: null }] : [head],
  }));
  mount();
  fireEvent.click(await screen.findByRole("button", { name: t("notify.errors") + " 4" }));
  const label = t("reports.v2.notifications.deliveries.columns.result_code.labels.smtp_unavailable");
  const result = await screen.findByText(new RegExp(label + ".*6:17"));
  fireEvent.click(result.closest("tr")!);
  const table = await within(screen.getByRole("dialog")).findByRole("table");
  const timeButton = within(table).getAllByRole("button")[0];
  expect(timeButton.style.whiteSpace).toBe("nowrap");
  expect(table.closest(".sli-ds-table")?.getAttribute("data-wrap")).toBe("all");
});

it("focuses Send test after a delayed mail status loads without subscriptions", async () => {
  const data = fixture();
  data.subscriptions = [];
  data.channels[0].minimum_severity = "medium";
  mock.list.mockResolvedValue(data);
  const status = await mock.smtpStatus();
  let resolve!: () => void;
  const waiting = new Promise<void>(done => { resolve = done; });
  mock.smtpStatus.mockImplementation(() => waiting.then(() => status));
  mount();
  fireEvent.click(await screen.findByRole("button", { name: t("notify.test") }));
  await screen.findByText(t("notify.smtp.loading"));
  resolve();
  const button = await screen.findByRole("button", { name: t("notify.sendTest") });
  expect(button).toHaveProperty("disabled", false);
  await waitFor(() => expect(document.activeElement).toBe(button));
  fireEvent.click(button);
  await waitFor(() => expect(mock.test).toHaveBeenCalledWith("smtp"));
});

it.each([true, false])("saves the connection before severity and retries only severity (failure %s)", async fail => {
  const data = fixture();
  data.channels[0].minimum_severity = "medium";
  data.subscriptions = [];
  mock.list.mockImplementation(async () => structuredClone(data));
  const status = await mock.smtpStatus();
  mock.smtpStatus.mockImplementation(async () => structuredClone(status));
  mock.smtpSave.mockImplementation(async () => {
    status.host = "updated.example.test";
    status.revision = data.channels[0].revision = 5;
    return { revision: 5, secret_set: true, needs_save: false };
  });
  if (fail) mock.update.mockRejectedValueOnce(new ApiResponseError(503));
  mock.update.mockImplementation(async () => { data.channels[0].minimum_severity = "critical"; });
  mount();
  fireEvent.click(await screen.findByRole("button", { name: t("notify.edit") }));
  const host = await screen.findByLabelText(t("notify.smtp.host"));
  expect(screen.getByLabelText(t("notify.smtp.username"))).toBeTruthy();
  expect(screen.getByLabelText(t("notify.smtp.password"))).toBeTruthy();
  expect(screen.queryByText(t("notify.emptyRules"))).toBeNull();
  const severity = () => screen.getByLabelText(t("notify.severityFrom"), { selector: "button" });
  const send = () => screen.getByRole("button", { name: t("notify.sendTest") });
  const save = () => within(screen.getByRole("dialog")).getByRole("button", { name: t("notify.save") });
  await chooseOption(severity(), "critical");
  expect(send()).toHaveProperty("disabled", true);
  fireEvent.change(host, { target: { value: "updated.example.test" } });
  fireEvent.click(save());
  if (fail) {
    await screen.findByText(t("pluginPage.saveFailed", { label: t("notify.minimumSeverity") }));
    await waitFor(() => expect(save()).toHaveProperty("disabled", false));
    expect(severity().textContent).toContain(t("shell.severity.critical"));
    expect(send()).toHaveProperty("disabled", true);
    fireEvent.click(save());
  }
  await waitFor(() => expect(send()).toHaveProperty("disabled", false));
  expect(mock.update).toHaveBeenCalledTimes(fail ? 2 : 1);
  expect(mock.update).toHaveBeenLastCalledWith("smtp", expect.objectContaining({ revision: 5, minimum_severity: "critical" }));
  expect(mock.smtpSave).toHaveBeenCalledTimes(1);
});

it.each(["syslog", "webhook"] as const)("tests saved %s without a rule or signing secret", async kind => {
  const data = fixture();
  data.subscriptions = [];
  data.channels = [{ ...data.channels[0], kind, tls_mode: "tls", minimum_severity: "low" }];
  mock.list.mockResolvedValue(data);
  vi.spyOn(api, "outboundStatus").mockImplementation(async () =>
    kind === "syslog" ? { host: "logs.example.test", port: 6514 } : { url: "https://example.test/hook", secret_set: false });
  mount();
  fireEvent.click(await screen.findByRole("button", { name: t("notify.test") }));
  const send = await screen.findByRole("button", { name: t("notify.sendTest") });
  await waitFor(() => expect(document.activeElement).toBe(send));
  fireEvent.click(send);
  await waitFor(() => expect(mock.test).toHaveBeenCalledWith(kind));
});
