// @vitest-environment jsdom
import { chooseOption } from "../../../tests/select-option";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({ bootstrap: vi.fn(), access: { capabilities: ["access.manage"] as string[] }, fetch: vi.fn() }));
vi.mock("../App", () => ({ useEffectiveAccess: () => state.access, useTimeZone: () => ({ timeZone: "UTC" }) }));

import { AccessCenterPage } from "./access";
import { api } from "../../api/client";
import { OverlayProvider } from "../../design-system";
import { localeRuntime, setLocale, t } from "../../i18n";

const people = [
  { id: 1, username: "synthetic.admin", role: "admin", is_active: true, is_service: false, last_login_at: "2026-11-13T12:00:00Z" },
  { id: 2, username: "synthetic.operator", role: "operator", is_active: true, is_service: false, last_login_at: null },
  { id: 3, username: "synthetic.viewer", role: "viewer", is_active: false, is_service: false, last_login_at: null },
];
const audit = Array.from({ length: 25 }, (_, index) => ({ id: index + 1, actor_type: "user", actor_id: 1, action: index === 24 ? "future_action" : "platform_setting_update", target_key: "ad.state", reason: null, outcome: "ok", created_at: "2026-11-13T12:00:00Z" }));
const response = (data: unknown, status = 200) => new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });
const mutations = () => state.fetch.mock.calls.filter(([, init]) => init?.method === "POST");

function mount() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  const view = render(<QueryClientProvider client={client}><OverlayProvider><AccessCenterPage/></OverlayProvider></QueryClientProvider>);
  return { ...view, client };
}

beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("ru");
  vi.stubGlobal("fetch", state.fetch);
  vi.spyOn(api, "bootstrap").mockImplementation(() => state.bootstrap());
  state.bootstrap.mockResolvedValue({ effective_role: "admin" });
  state.access = { capabilities: ["access.manage"] };
  state.fetch.mockImplementation(async (url: string, init?: RequestInit) => {
    if (init?.method === "POST") return response({ item: {} });
    if (url === "/api/auth/users") return response({ items: [...people, { ...people[0], id: 4, username: "synthetic.service", is_service: true }], roles: [] });
    if (url.startsWith("/api/v1/access/audit?limit=100")) return response({ items: audit, limit: 100 });
    if (url === "/api/v2/reports") return response({ items: [{ key: "ad.infrastructure", title: "AD status" }] });
    throw new Error(`Unexpected test request: ${url}`);
  });
});
afterEach(() => { cleanup(); setLocale("ru"); vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.resetAllMocks(); });

it("names settings, objects and old and new values without displaying a secret", async () => {
  state.fetch.mockImplementation(async (url: string) => {
    if (url.startsWith("/api/v1/access/audit?")) return response({ items: [
      { ...audit[0], action: "platform_setting_update", target_type: "platform_setting", target_key: "ad.password_max_age_days",
        details_json: { plugin_id: "sli.ad", changes: [{ setting: "ad.password_max_age_days", previous: 180, value: 60 }] } },
      { ...audit[1], action: "agent_collection_update", target_type: "agent", target_key: "fixture-agent",
        details_json: { object_name: "fixture-host", changes: [{ setting: "interval_seconds", previous: 60, value: 61 }] } },
      { ...audit[2], action: "notification_channel_update", target_type: "notification_channel", target_key: "telegram",
        details_json: { changes: [{ setting: "telegram_token", secret: true, value: "synthetic-secret" }] } },
    ] });
    return response({ items: people });
  });
  mount();
  fireEvent.click(await screen.findByRole("tab", { name: t("access.people.audit.title") }));
  const platform = (await screen.findByText(/180 → 60/)).closest("tr")!;
  expect(platform.textContent).toContain(t("plugins.sli.ad.settings.ad.password_max_age_days.label"));
  expect(platform.textContent).toContain(t("plugins.sli.ad.name"));
  const agent = screen.getByText(/60 → 61/).closest("tr")!;
  expect(agent.textContent).toContain(t("agents.interval"));
  expect(agent.textContent).toContain("fixture-host");
  expect(screen.getByText(/Изменён/)).toBeTruthy();
  expect(screen.queryByText(/synthetic-secret/)).toBeNull();
});

it.each(["ru", "en"] as const)("keeps empty people and audit lists out of the error state in %s", async locale => {
  setLocale(locale);
  state.fetch.mockImplementation(async () => response({ items: [], roles: [] }));
  const { container } = mount();
  expect(await screen.findByText(t("access.people.empty"))).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: t("access.people.audit.title") }));
  expect(await screen.findByText(t("access.people.audit.empty"))).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(container.querySelector('[data-state="error"], [data-state="unavailable"]')).toBeNull();
});

it.each(["ru", "en"] as const)("shows the user endpoint's people and roles without access or assignment blocks in %s", async locale => {
  setLocale(locale);
  const { container } = mount();
  expect(await screen.findByText("synthetic.admin")).toBeTruthy();
  const table = screen.getByRole("table", { name: t("access.people.title") });
  expect(within(table).getByText(t("access.admin.roles.admin.label"))).toBeTruthy();
  expect(within(table).getByText(t("access.people.role.operator"))).toBeTruthy();
  expect(within(table).getByText(t("access.people.role.viewer"))).toBeTruthy();
  expect(within(table).getByText(t("access.admin.status.disabled"))).toBeTruthy();
  expect(screen.queryByText("synthetic.service")).toBeNull();
  expect(within(table).getAllByText(t("access.people.neverSignedIn")).length).toBeGreaterThan(0);
  for (const key of ["access.center.recent_assignments", "access.user.reports.title"]) {
    expect(screen.queryByText(t(key as Parameters<typeof t>[0]))).toBeNull();
  }
  expect(container.querySelector("details,.sli-ds-metrics,.sli-ds-state--banner")).toBeNull();
  expect(screen.queryByRole("combobox")).toBeNull();
  expect(mutations()).toHaveLength(0);
  if (locale === "en") expect(container.textContent).not.toMatch(/[А-Яа-яЁё]/);
});

it.each(["viewer", "admin"])("creates a user with the entered name, password and %s role, then copies the accepted password", async role => {
  const user = userEvent.setup();
  const clipboard = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue();
  mount();
  await user.click(await screen.findByRole("button", { name: "Добавить пользователя" }));
  const dialog = screen.getByRole("dialog");
  const save = within(dialog).getByRole("button", { name: "Сохранить" });
  expect((save as HTMLButtonElement).disabled).toBe(true);
  expect(within(dialog).getByLabelText("Пароль").getAttribute("aria-describedby")).toBe(within(dialog).getByText("Не менее 12 символов.").id);
  expect(within(dialog).queryByRole("option", { name: "Оператор" })).toBeNull();
  fireEvent.change(within(dialog).getByLabelText("Имя"), { target: { value: "synthetic.colleague" } });
  await chooseOption(within(dialog).getByLabelText("Роль", { selector: "button" }), role);
  fireEvent.change(within(dialog).getByLabelText("Пароль"), { target: { value: "Synthetic-only-pass-69" } });
  await user.click(save);
  await within(dialog).findByRole("button", { name: "Скопировать" });
  expect(mutations()).toHaveLength(1);
  expect(mutations()[0][0]).toBe("/api/auth/users");
  expect(JSON.parse(mutations()[0][1].body)).toEqual({ username: "synthetic.colleague", role, password: "Synthetic-only-pass-69" });
  await user.click(within(dialog).getByRole("button", { name: "Скопировать" }));
  expect(clipboard).toHaveBeenCalledWith("Synthetic-only-pass-69");
  expect(await within(dialog).findByRole("status")).toHaveProperty("textContent", "Скопировано");
  await user.click(within(dialog).getByRole("button", { name: t("drawer.close") }));
  await user.click(screen.getByRole("button", { name: "Добавить пользователя" }));
  expect((screen.getByLabelText("Пароль") as HTMLInputElement).value).toBe("");
  expect(screen.queryByRole("button", { name: "Скопировать" })).toBeNull();
});

it("changes an existing operator to a beta role and can change it back after saving", async () => {
  const user = userEvent.setup();
  mount();
  const row = (await screen.findByText("synthetic.operator")).closest("tr")!;
  await user.click(row);
  await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Сменить роль" }));
  const dialog = screen.getByRole("dialog");
  const select = within(dialog).getByLabelText("Роль", { selector: "button" });
  await user.click(select);
  expect((await screen.findByRole("option", { name: "Оператор" })).getAttribute("aria-disabled")).toBe("true");
  await user.keyboard("{Escape}");
  await chooseOption(select, "viewer");
  await user.click(within(dialog).getByRole("button", { name: "Сохранить" }));
  expect(await within(dialog).findByRole("status")).toHaveProperty("textContent", expect.stringMatching(/^Сохранено в \d\d\.\d\d\.\d{4}, \d\d:\d\d$/));
  await chooseOption(select, "admin");
  await user.click(within(dialog).getByRole("button", { name: "Сохранить" }));
  await waitFor(() => expect(mutations()).toHaveLength(2));
  expect(mutations().map(([url, init]) => [url, JSON.parse(init.body)])).toEqual([
    ["/api/auth/users/2", { role: "viewer" }], ["/api/auth/users/2", { role: "admin" }],
  ]);
});

it("places a rejected password's error at its field and does not offer to copy it", async () => {
  const original = state.fetch.getMockImplementation()!;
  state.fetch.mockImplementation((url: string, init?: RequestInit) => init?.method === "POST"
    ? response({ error: "password_must_be_at_least_12_characters" }, 400) : original(url, init));
  const user = userEvent.setup();
  mount();
  await user.click(await screen.findByRole("button", { name: "Добавить пользователя" }));
  const dialog = screen.getByRole("dialog");
  await user.type(within(dialog).getByLabelText("Имя"), "synthetic.colleague");
  await user.type(within(dialog).getByLabelText("Пароль"), "Synthetic-only-pass-69");
  await user.click(within(dialog).getByRole("button", { name: "Сохранить" }));
  const error = await within(dialog).findByRole("alert");
  expect(error.textContent).toBe("Пароль должен содержать не менее 12 символов");
  expect(error.parentElement).toBe(within(dialog).getByLabelText("Пароль").parentElement);
  expect(within(dialog).queryByRole("button", { name: "Скопировать" })).toBeNull();
});

it("confirms disabling by name in a product modal, respects cancellation and enables a disabled user", async () => {
  const confirmSpy = vi.spyOn(window, "confirm");
  const user = userEvent.setup();
  mount();
  const row = (await screen.findByText("synthetic.admin")).closest("tr")!;
  await user.click(row);
  const drawer = screen.getByRole("dialog", { name: "synthetic.admin" });
  await user.click(within(drawer).getByRole("button", { name: "Отключить" }));
  const confirmModal = screen.getAllByRole("dialog").at(-1)!;
  expect(confirmModal.textContent).toContain("synthetic.admin");
  const dangerConfirm = within(confirmModal).getByRole("button", { name: "Отключить" });
  expect(dangerConfirm.hasAttribute("data-danger")).toBe(true);
  await user.click(within(confirmModal).getByRole("button", { name: t("access.admin.button.cancel") }));
  expect(mutations()).toHaveLength(0);
  await user.click(within(drawer).getByRole("button", { name: "Отключить" }));
  await user.click(within(screen.getAllByRole("dialog").at(-1)!).getByRole("button", { name: "Отключить" }));
  await waitFor(() => expect(mutations()).toHaveLength(1));
  const disabled = screen.getByText("synthetic.viewer").closest("tr")!;
  await user.click(within(drawer).getByRole("button", { name: t("drawer.close") }));
  await user.click(disabled);
  const disabledDrawer = screen.getByRole("dialog", { name: "synthetic.viewer" });
  expect((within(disabledDrawer).getByRole("button", { name: "Сбросить пароль" }) as HTMLButtonElement).disabled).toBe(true);
  await user.click(within(disabledDrawer).getByRole("button", { name: "Включить" }));
  const enableModal = screen.getAllByRole("dialog").at(-1)!;
  expect(within(enableModal).getByRole("button", { name: "Включить" }).hasAttribute("data-danger")).toBe(false);
  await user.click(within(enableModal).getByRole("button", { name: "Включить" }));
  await waitFor(() => expect(mutations()).toHaveLength(2));
  expect(mutations().map(([url, init]) => [url, JSON.parse(init.body)])).toEqual([
    ["/api/auth/users/1", { is_active: false }], ["/api/auth/users/3", { is_active: true }],
  ]);
  expect(confirmSpy).not.toHaveBeenCalled();
});

it("resets the selected user's password through the existing endpoint after modal confirmation", async () => {
  const confirmSpy = vi.spyOn(window, "confirm");
  const user = userEvent.setup();
  mount();
  const row = (await screen.findByText("synthetic.admin")).closest("tr")!;
  await user.click(row);
  await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Сбросить пароль" }));
  const drawer = screen.getByRole("dialog", { name: t("access.admin.action.resetPassword") });
  await user.type(within(drawer).getByLabelText("Новый пароль"), "Synthetic-reset-only-69");
  await user.click(within(drawer).getByRole("button", { name: "Сохранить" }));
  const confirmModal = screen.getAllByRole("dialog").at(-1)!;
  expect(confirmModal.textContent).toContain("synthetic.admin");
  const confirmBtn = within(confirmModal).getByRole("button", { name: t("access.admin.button.confirmReset") });
  expect(confirmBtn.hasAttribute("data-danger")).toBe(true);
  await user.click(confirmBtn);
  await within(drawer).findByRole("status");
  expect(mutations().map(([url, init]) => [url, JSON.parse(init.body)])).toEqual([["/api/auth/users/1/password", { password: "Synthetic-reset-only-69" }]]);
  expect((within(drawer).getByLabelText("Новый пароль") as HTMLInputElement).value).toBe("");
  expect(confirmSpy).not.toHaveBeenCalled();
});

it.each(["ru", "en"] as const)("keeps uncollapsed records and hides unknown codes in %s", async locale => {
  setLocale(locale);
  const user = userEvent.setup();
  mount();
  await screen.findByText("synthetic.admin");
  await user.click(screen.getByRole("tab", { name: t("access.people.audit.title") }));
  await user.click(await screen.findByRole("checkbox", { name: t("journal.collapse") }));
  const unknown = await screen.findByText(locale === "ru" ? "Действие в SLI" : "Action in SLI");
  expect(screen.queryByText("future_action")).toBeNull();
  const table = screen.getByRole("table", { name: t("access.people.audit.title") });
  expect(within(table).getAllByRole("row")).toHaveLength(audit.length + 1);
  expect(within(table).getAllByText(t("access.audit.actions.platform_setting_update"))).toHaveLength(24);
  expect(within(table).getAllByText("synthetic.admin")).toHaveLength(25);
  await waitFor(() => expect(within(table).getAllByText(locale === "en" ? "Active Directory health" : "AD status")).toHaveLength(25));
  await user.click(unknown);
  const dialog = screen.getByRole("dialog");
  expect(within(dialog).getByText(t("access.center.audit.basis")).nextElementSibling?.textContent).toBe("—");
});

it.each(["viewer", "operator", "failed", "pending"])("does not request the user inventory when the effective role is %s", async role => {
  if (role === "pending") state.bootstrap.mockImplementation(() => new Promise(() => {}));
  else if (role === "failed") state.bootstrap.mockRejectedValue(new Error("synthetic failure"));
  else state.bootstrap.mockResolvedValue({ effective_role: role, principal: { role: "admin" } });
  const { client } = mount();
  await act(async () => {});
  if (role !== "pending") await waitFor(() => expect(client.isFetching()).toBe(0));
  expect(state.fetch.mock.calls.some(([url]) => url === "/api/auth/users")).toBe(false);
  expect(screen.queryByRole("button", { name: "Добавить пользователя" })).toBeNull();
  if (role === "failed") {
    expect(screen.getByRole("alert").getAttribute("data-state")).toBe("unavailable");
    expect(screen.queryByText(t("state.denied.title"))).toBeNull();
    state.bootstrap.mockResolvedValueOnce({ effective_role: "admin" });
    fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
    expect(await screen.findByText("synthetic.admin")).toBeTruthy();
  }
});

it.each(["en", "ru"] as const)("names user actions, failures and deleted accounts in %s", async locale => {
  setLocale(locale);
  const original = state.fetch.getMockImplementation()!;
  const actions = ["user_created", "user_password_reset", "password_changed", "user_role_changed",
    "user_disabled", "user_enabled", "user_deleted"] as const;
  const items = actions.map((action, index) => ({
    ...audit[index], action, subject_type: "user", subject_id: 9, target_key: null,
    details_json: { account_name: "synthetic.former" },
  }));
  state.fetch.mockImplementation((url: string, init?: RequestInit) => url.startsWith("/api/v1/access/audit?")
    ? response({ items: [...items, { ...items[1], id: 10, outcome: "failed" }] }) : original(url, init));
  mount();
  await screen.findByText("synthetic.admin");
  fireEvent.click(screen.getByRole("tab", { name: t("access.people.audit.title") }));
  const table = await screen.findByRole("table", { name: t("access.people.audit.title") });
  for (const action of actions) {
    const row = within(table).getByText(t(`access.audit.actions.${action}`)).closest("tr")!;
    expect(row.textContent).toContain("synthetic.former");
    expect(row.textContent).toContain("synthetic.admin");
  }
  expect(within(table).getByText(t("access.audit.attemptFailed", { action: t("access.audit.actions.user_password_reset") }))).toBeTruthy();
});

it("does not attribute an API key's action to a person with the same numeric identifier", async () => {
  const original = state.fetch.getMockImplementation()!;
  state.fetch.mockImplementation((url: string, init?: RequestInit) => url.startsWith("/api/v1/access/audit?limit=100")
    ? response({ items: [{ ...audit[0], actor_type: "api_key" }], limit: 100 }) : original(url, init));
  const user = userEvent.setup();
  mount();
  await screen.findByText("synthetic.admin");
  await user.click(screen.getByRole("tab", { name: "Журнал" }));
  const table = await screen.findByRole("table", { name: "Журнал" });
  expect(within(table).queryByText("synthetic.admin")).toBeNull();
  expect(within(table).queryByRole("columnheader", { name: t("access.people.audit.actor") })).toBeNull();
});

it("opens the role descriptions from a user row and gives that list a distinct tab label", async () => {
  mount();
  await screen.findByRole("tab", { name: "Учётные записи" });
  const table = await screen.findByRole("table", { name: t("access.people.title") });
  expect(screen.queryByRole("tab", { name: t("access.people.title") })).toBeNull();
  expect(screen.getByRole("link", { name: "Заявки на доступ" }).getAttribute("href")).toBe("/app/access-requests");
  fireEvent.click(within(table).getByText("synthetic.operator").closest("tr")!);
  fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: t("access.people.changeRole") }));
  const dialog = screen.getByRole("dialog", { name: t("access.people.changeRole") });
  const policy = within(dialog).getByRole("table", { name: t("access.admin.section.roles") });
  expect(within(policy).getByRole("columnheader", { name: "Что может" })).toBeTruthy();
  expect(within(policy).getByText(t("access.admin.roles.operator.description"))).toBeTruthy();
  expect(within(policy).getByText(t("access.admin.roles.admin.description"))).toBeTruthy();
});

it("shows a grouped Telegram change with its raw records and attributes local automation to SLI", async () => {
  const original = state.fetch.getMockImplementation()!;
  const first = { ...audit[0], actor_id: null, actor_type: "local", action: "notification_channel_update",
    target_type: "notification_channel", target_key: "telegram", created_at: "2026-11-13T11:59:00Z" };
  const last = { ...first, id: 2, created_at: "2026-11-13T12:00:00Z" };
  state.fetch.mockImplementation((url: string, init?: RequestInit) => url.includes("collapse=1")
    ? response({ items: [{ ...last, occurrences: [last, first] }], limit: 100 }) : original(url, init));
  mount();
  fireEvent.click(await screen.findByRole("tab", { name: "Журнал" }));
  const table = await screen.findByRole("table", { name: "Журнал" });
  const row = within(table).getByText("Изменены настройки Telegram").closest("tr")!;
  expect(within(row).getByRole("cell", { name: "SLI" })).toBeTruthy();
  expect(within(row).getByRole("cell", { name: "2" })).toBeTruthy();
  fireEvent.click(row);
  const dialog = screen.getByRole("dialog", { name: "Изменены настройки Telegram" });
  expect(within(dialog).getByRole("table")).toBeTruthy();
});

it("loads the inventory error independently and retries it", async () => {
  const original = state.fetch.getMockImplementation()!;
  state.fetch.mockImplementation((url: string, init?: RequestInit) => url === "/api/auth/users" ? response({ error: "synthetic_unavailable" }, 503) : original(url, init));
  const user = userEvent.setup();
  mount();
  expect(await screen.findByText("Не удалось загрузить список пользователей")).toBeTruthy();
  state.fetch.mockImplementation(original);
  await user.click(screen.getByRole("button", { name: "Повторить" }));
  expect(await screen.findByText("synthetic.admin")).toBeTruthy();
});

it("opens user facts and actions using the row keyboard action", async () => {
  mount();
  const row = (await screen.findByText("synthetic.admin")).closest("tr")!;
  fireEvent.keyDown(row, { key: "Enter" });
  const dialog = screen.getByRole("dialog");
  expect(within(dialog).getByRole("heading", { name: "synthetic.admin" })).toBeTruthy();
  expect(within(dialog).getByText("Последний вход").nextElementSibling?.textContent).toBe("13.11.2026, 12:00");
  expect(within(dialog).getByRole("button", { name: "Сбросить пароль" })).toBeTruthy();
  expect(within(dialog).queryByText("Идентификатор пользователя")).toBeNull();
});

it("localizes audit outcome and event families and omits raw internal IDs", async () => {
  const original = state.fetch.getMockImplementation()!;
  state.fetch.mockImplementation((url: string, init?: RequestInit) => url.startsWith("/api/v1/access/audit?")
    ? response({ items: [
      { ...audit[0], id: 91, actor_id: 1, subject_id: 2, outcome: "denied", action: "agent_collection_update",
        target_type: "agent", target_key: "fixture-agent",
        details_json: { object_name: "ws01", changes: [{ setting: "families", previous: { logons: true }, value: { logons: true, processes: true, usb: true } }] } },
      { ...audit[0], id: 92, outcome: "failed" },
    ] })
    : original(url, init));
  const user = userEvent.setup();
  mount();
  await user.click(await screen.findByRole("tab", { name: t("access.people.audit.title") }));
  const row = await screen.findByText(/Входы и выходы, Процессы, USB/);
  expect(row.textContent).not.toContain("logons");
  await user.click(row.closest("tr")!);
  const dialog = screen.getByRole("dialog");
  expect(within(dialog).getByText(t("access.center.effect.denied"))).toBeTruthy();
  expect(within(dialog).queryByText(t("access.people.audit.actorId"))).toBeNull();
  expect(within(dialog).queryByText(t("access.people.audit.subjectId"))).toBeNull();
  expect(within(dialog).queryByText(t("access.audit.targetKey"))).toBeNull();
  await user.click(within(dialog).getByRole("button", { name: t("drawer.close") }));
  await user.click(screen.getByText(t("access.audit.actions.platform_setting_update")).closest("tr")!);
  expect(within(screen.getByRole("dialog")).getByText(t("operations.actions.sectionStatusFailed"))).toBeTruthy();
});

it.each(["en", "ru"] as const)("combines visible journal twins without exposing hidden keys in %s", async locale => {
  setLocale(locale);
  const review = { ...audit[0], action: "workstation_software_review_changed", target_type: "workstation_software_change", target_key: "change-a" };
  const setting = { ...audit[2], target_type: "platform_setting", target_key: "windows_auth.distributed_min_sources" };
  const original = state.fetch.getMockImplementation()!;
  state.fetch.mockImplementation((url: string, init?: RequestInit) => url.includes("collapse=1")
    ? response({ items: [review, { ...review, id: 2, target_key: "change-b" }, setting,
      { ...setting, id: 4, details_json: { plugin_id: "sli.ad" }, reason: "different" }] }) : original(url, init));
  mount();
  fireEvent.click(await screen.findByRole("tab", { name: t("access.people.audit.title") }));
  const table = within(await screen.findByRole("table", { name: t("access.people.audit.title") }));
  for (const action of [locale === "ru" ? "Отмечено ПО рабочих станций" : "Workstation software review changed",
    t("access.audit.actions.platform_setting_update")]) {
    const row = table.getByText(action).closest("tr")!;
    expect(within(row).getByRole("cell", { name: "2" })).toBeTruthy();
  }
  expect(table.getByText("Active Directory · " + t("platformSettings.spray.distributed_min_sources.title"))).toBeTruthy();
  expect(table.queryByText(/workstation_software_review_changed|change-[ab]/)).toBeNull();
});
