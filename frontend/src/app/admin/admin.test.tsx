// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { chooseOption } from "../../../tests/select-option";
import { OverlayProvider } from "../../design-system";
import { localeRuntime, setLocale, t } from "../../i18n";
import { AdminPage } from "./admin";

const state = vi.hoisted(() => ({
  bootstrap: vi.fn(),
  users: vi.fn(),
  apiKeys: vi.fn(),
  createUser: vi.fn(),
  updateUser: vi.fn(),
  resetPassword: vi.fn(),
  createApiKey: vi.fn(),
  revokeApiKey: vi.fn(),
}));

vi.mock("../App", () => ({ useTimeZone: () => ({ timeZone: "UTC" }) }));
vi.mock("../../api/client", async (original) => ({
  ...(await original<typeof import("../../api/client")>()),
  api: {
    ...(await original<typeof import("../../api/client")>()).api,
    bootstrap: () => state.bootstrap(),
    adminUsers: () => state.users(),
    apiKeys: () => state.apiKeys(),
    createUser: (body: unknown) => state.createUser(body),
    updateUser: (id: number, body: unknown) => state.updateUser(id, body),
    resetUserPassword: (id: number, password: string) => state.resetPassword(id, password),
    createApiKey: (body: unknown) => state.createApiKey(body),
    revokeApiKey: (id: number) => state.revokeApiKey(id),
  },
}));

const roles = [
  { id: "viewer", label: "ИБ", description: "Расследования, события и отчёты ИБ" },
  { id: "operator", label: "ИТ", description: "Отчёты ИБ и эксплуатационные отчёты" },
  { id: "admin", label: "Администратор", description: "Полный доступ и управление пользователями" },
];
const users = [
  { id: 1, username: "alice", role: "viewer", is_active: true, is_service: false, last_login_at: null },
];
const keys = [
  { id: 10, label: "siem-reader", key_prefix: "sli_k1", role: "viewer", created_at: "2026-11-01T10:00:00Z", last_used_at: null, is_active: true, revoked_at: null },
];

function mount() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  return render(<QueryClientProvider client={client}><OverlayProvider><AdminPage/></OverlayProvider></QueryClientProvider>);
}

beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("ru");
  state.bootstrap.mockResolvedValue({ effective_role: "admin" });
  state.users.mockResolvedValue({ items: users, roles });
  state.apiKeys.mockResolvedValue({ items: keys });
  state.createUser.mockResolvedValue({ item: users[0] });
  state.updateUser.mockResolvedValue({ item: users[0] });
  state.resetPassword.mockResolvedValue({});
  state.createApiKey.mockResolvedValue({ item: keys[0], token: "synthetic-token" });
  state.revokeApiKey.mockResolvedValue({});
});

afterEach(() => {
  cleanup();
  setLocale("ru");
  vi.restoreAllMocks();
  vi.clearAllMocks();
});

it("shows unavailable state with retry when bootstrap fails and recovers on retry", async () => {
  state.bootstrap.mockRejectedValueOnce(new Error("network"));
  mount();
  const alert = await screen.findByRole("alert");
  expect(alert.getAttribute("data-state")).toBe("unavailable");
  expect(screen.queryByText(t("state.denied.title"))).toBeNull();
  expect(state.users).not.toHaveBeenCalled();

  state.bootstrap.mockResolvedValueOnce({ effective_role: "admin" });
  fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
  expect(await screen.findByText("alice")).toBeTruthy();
});

it("uses product modals with localized role labels for user creation, role change and user toggle", async () => {
  const confirmSpy = vi.spyOn(window, "confirm");
  const user = userEvent.setup();
  mount();
  await screen.findByText("alice");

  // 1. Create user -> localized role label «Наблюдатель», not "viewer"
  fireEvent.change(screen.getByLabelText(t("access.admin.field.username")), { target: { value: "bob" } });
  fireEvent.change(screen.getByLabelText(t("access.admin.field.password")), { target: { value: "Synthetic-pass-123" } });
  fireEvent.click(screen.getByRole("button", { name: t("access.admin.button.create") }));
  let modal = screen.getByRole("dialog");
  expect(modal.textContent).toContain("Наблюдатель");
  expect(modal.textContent).not.toContain("viewer");
  fireEvent.click(within(modal).getByRole("button", { name: t("access.admin.button.cancel") }));
  expect(state.createUser).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: t("access.admin.button.create") }));
  fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: t("access.admin.button.create") }));
  await waitFor(() => expect(state.createUser).toHaveBeenCalledWith({ username: "bob", password: "Synthetic-pass-123", role: "viewer" }));

  // 2. Change role -> localized role label «Администратор», not "admin"
  await chooseOption(screen.getByLabelText(t("access.admin.users.aria.role", { username: "alice" }), { selector: "button" }), "admin");
  modal = screen.getByRole("dialog");
  expect(modal.textContent).toContain("Администратор");
  expect(modal.textContent).not.toContain("admin");
  fireEvent.click(within(modal).getByRole("button", { name: t("access.people.save") }));
  await waitFor(() => expect(state.updateUser).toHaveBeenCalledWith(1, { role: "admin" }));

  // 3. Disable user -> data-danger confirm button
  fireEvent.click(screen.getByRole("button", { name: t("access.admin.status.active") }));
  modal = screen.getByRole("dialog");
  const disableBtn = within(modal).getByRole("button", { name: t("access.admin.action.disable") });
  expect(disableBtn.hasAttribute("data-danger")).toBe(true);
  fireEvent.click(disableBtn);
  await waitFor(() => expect(state.updateUser).toHaveBeenCalledWith(1, { is_active: false }));
  expect(confirmSpy).not.toHaveBeenCalled();
  void user;
});

it("uses product modals with localized role labels for password reset and API keys", async () => {
  const confirmSpy = vi.spyOn(window, "confirm");
  mount();
  await screen.findByText("alice");

  // 4. Reset password -> data-danger confirm button
  fireEvent.click(screen.getByRole("button", { name: t("access.admin.action.resetPassword") }));
  fireEvent.change(screen.getByLabelText(t("access.admin.reset.newPassword")), { target: { value: "Synthetic-reset-123" } });
  fireEvent.click(screen.getByRole("button", { name: t("access.admin.button.confirmReset") }));
  let modal = screen.getByRole("dialog");
  const resetBtn = within(modal).getByRole("button", { name: t("access.admin.button.confirmReset") });
  expect(resetBtn.hasAttribute("data-danger")).toBe(true);
  fireEvent.click(resetBtn);
  await waitFor(() => expect(state.resetPassword).toHaveBeenCalledWith(1, "Synthetic-reset-123"));

  // 5. Create API key -> localized role label «Наблюдатель», not "viewer"
  fireEvent.change(screen.getByLabelText(t("access.admin.keys.field.label")), { target: { value: "ci-bot" } });
  fireEvent.click(screen.getByRole("button", { name: t("access.admin.button.createKey") }));
  modal = screen.getByRole("dialog");
  expect(modal.textContent).toContain("Наблюдатель");
  expect(modal.textContent).not.toContain("viewer");
  fireEvent.click(within(modal).getByRole("button", { name: t("access.admin.button.createKey") }));
  await waitFor(() => expect(state.createApiKey).toHaveBeenCalledWith({ label: "ci-bot", role: "viewer" }));

  // 6. Revoke API key -> data-danger confirm button
  fireEvent.click(screen.getByRole("button", { name: t("access.admin.action.revoke") }));
  modal = screen.getByRole("dialog");
  const revokeBtn = within(modal).getByRole("button", { name: t("access.admin.action.revoke") });
  expect(revokeBtn.hasAttribute("data-danger")).toBe(true);
  fireEvent.click(revokeBtn);
  await waitFor(() => expect(state.revokeApiKey).toHaveBeenCalledWith(10));

  expect(confirmSpy).not.toHaveBeenCalled();
});
