// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { OperationsPage } from "./operations";
import { api, ApiResponseError, type BackupList, type StorageOverview } from "../../api/client";
import { localeRuntime, setLocale, t } from "../../i18n";

const access = vi.hoisted(() => ({ platform_owner: true, preview: false }));
vi.mock("../App", () => ({ useTimeZone: () => ({ timeZone: "UTC" }), useEffectiveAccess: () => access }));
vi.mock("../../api/client", async original => {
  const actual = await original<typeof import("../../api/client")>();
  return { ...actual, api: { ...actual.api, bootstrap: vi.fn(), storageOverview: vi.fn(), storageRetention: vi.fn(),
    plugins: vi.fn(), updatePlatformSetting: vi.fn(), backupSettings: vi.fn(), readStorageBackupSettings: vi.fn(),
    updateBackupSettings: vi.fn(), backups: vi.fn(), readStorageBackups: vi.fn(), runBackup: vi.fn() } };
});

const eventKey = "storage.event_retention_days";
const retention = { [eventKey]: "14", "ad.snapshot_history_days": "365", "workstations.evidence_retention_days": "90" };
const settings = { enabled: true, path: "/mnt/backup/sli", time: "03:00", copies: 7, revision: "r1", storage_status: "ready" } as const;
const overview: StorageOverview = { storage: { places: [
  { place: "database", path: "/srv/sli-db", sli_bytes: 57 * 2 ** 30, free_bytes: 43 * 2 ** 30,
    total_bytes: 110 * 2 ** 30, forecast_days: 140 },
  { place: "inbox", path: "/var/lib/sli", mount_point: "/var", sli_bytes: 253 * 2 ** 20, free_bytes: 5 * 2 ** 30,
    total_bytes: 32 * 2 ** 30, forecast_days: 60 },
] } };
const backups: BackupList = { run: { status: "idle" }, items: [
  { backup_id: "20261204T030000.000000Z", finished_at_utc: "2026-12-04T03:00:00Z",
    status: "created", size_bytes: 4096, verified_at_utc: null },
  { backup_id: "20261203T030000.000000Z", finished_at_utc: "2026-12-03T03:00:00Z",
    status: "failed", size_bytes: null, verified_at_utc: null, message: { code: "backupRuns.lowSpace", params: {} } },
] };

function mount() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><OperationsPage/></QueryClientProvider>);
}
const events = () => screen.findByRole<HTMLInputElement>("spinbutton", { name: t("operations.retention.events") });
const save = () => screen.getByRole<HTMLButtonElement>("button", { name: t("operations.settings.save") });
const run = () => screen.getByRole<HTMLButtonElement>("button", { name: t("backupRuns.run") });
const editEvent = async (value: string) => fireEvent.change(await events(), { target: { value } });

beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("ru");
  access.platform_owner = true;
  access.preview = false;
  vi.mocked(api.bootstrap).mockResolvedValue({ effective_role: "admin" } as Awaited<ReturnType<typeof api.bootstrap>>);
  vi.mocked(api.storageOverview).mockResolvedValue(overview);
  vi.mocked(api.storageRetention).mockResolvedValue(retention);
  vi.mocked(api.plugins).mockResolvedValue({ items: [{ plugin_id: "sli.workstations", enabled: true }] } as Awaited<ReturnType<typeof api.plugins>>);
  vi.mocked(api.backupSettings).mockResolvedValue(settings);
  vi.mocked(api.readStorageBackupSettings).mockResolvedValue({ ...settings, revision: null });
  vi.mocked(api.backups).mockResolvedValue(backups);
  vi.mocked(api.readStorageBackups).mockResolvedValue(backups);
  vi.mocked(api.updatePlatformSetting).mockImplementation(async (key, value) => ({ item: { key, value } } as Awaited<ReturnType<typeof api.updatePlatformSetting>>));
  vi.mocked(api.updateBackupSettings).mockImplementation(async fields => ({ ...settings, ...fields, revision: "r2" }));
});
afterEach(() => { cleanup(); vi.resetAllMocks(); });

it("shows SLI's own bytes per disk, all retention periods and the backup outcomes", async () => {
  mount();
  const disk = await screen.findByRole("table", { name: "Диски" });
  expect(within(disk).getByRole("row", { name: /База данных/ }).textContent).toContain("57 ГБ");
  expect(within(disk).getByRole("row", { name: /Приём событий/ }).textContent).toContain("253 МБ");
  expect(within(disk).getByText("/srv/sli-db")).toBeTruthy();
  expect((await events()).value).toBe("14");
  expect(screen.getByRole<HTMLInputElement>("spinbutton", { name: t("operations.history.title") }).value).toBe("365");
  expect((await screen.findByRole<HTMLInputElement>("spinbutton", { name: t("operations.retention.workstations") })).value).toBe("90");
  const list = await screen.findByRole("table", { name: t("backupSettings.title") });
  expect(within(list).getByText("Не создана: мало места")).toBeTruthy();
  expect(within(list).getAllByText("—").length).toBeGreaterThan(0);
  expect(screen.getByLabelText<HTMLInputElement>(t("backupSettings.time")).value).toBe("03:00");
  expect(screen.queryByRole("button", { name: t("operations.settings.save") })).toBeNull();
});

it("keeps the saved disk forecast while editing and reverting retention", async () => {
  mount();
  const disks = within(await screen.findByRole("table", { name: "Диски" }));
  await editEvent("30");
  expect(disks.getByText("≈ 140 дней")).toBeTruthy();
  expect(disks.getByText("≈ 60 дней")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Вернуть 14" }));
  expect((await events()).value).toBe("14");
  expect(screen.getByText("≈ 60 дней")).toBeTruthy();
  expect(api.updatePlatformSetting).not.toHaveBeenCalled();
});

it.each([["30", false], ["7", true]])("asks once before writing an event period of %s days", async (value, shorter) => {
  mount();
  await editEvent("6");
  expect(save().disabled).toBe(true);
  await editEvent(value);
  fireEvent.click(save());
  const dialog = await screen.findByRole("dialog");
  expect(within(dialog).getByText(/Диска \/var хватит примерно.*60 дней/)).toBeTruthy();
  expect(!!within(dialog).queryByText(t("operations.retention.deleteOlder"))).toBe(shorter);
  expect(api.updatePlatformSetting).not.toHaveBeenCalled();
  fireEvent.click(within(dialog).getByRole("button", { name: t("operations.settings.save") }));
  await waitFor(() => expect(api.updatePlatformSetting).toHaveBeenCalledWith(eventKey, value));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
});

it("preserves the draft and identifies a failed directory in the page save bar", async () => {
  vi.mocked(api.updateBackupSettings).mockRejectedValueOnce(new ApiResponseError(400, "native_backup_root_untrusted"));
  mount();
  const path = await screen.findByLabelText<HTMLInputElement>(t("backupSettings.path"));
  fireEvent.change(path, { target: { value: "/mnt/backup/new" } });
  fireEvent.click(save());
  expect((await screen.findByRole("alert")).textContent).toContain("/mnt/backup/new");
  expect(path.getAttribute("aria-invalid")).toBe("true");
  expect(path.value).toBe("/mnt/backup/new");
  expect(run().disabled).toBe(true);
  fireEvent.click(save());
  await waitFor(() => expect(path.getAttribute("aria-invalid")).toBe("false"));
});

it("disables manual backup until the changed backup directory is saved", async () => {
  mount();
  const path = await screen.findByLabelText<HTMLInputElement>(t("backupSettings.path"));
  await waitFor(() => expect(run().disabled).toBe(false));
  fireEvent.change(path, { target: { value: "/mnt/backup/new" } });
  expect(run().disabled).toBe(true);
  fireEvent.click(run());
  expect(api.runBackup).not.toHaveBeenCalled();

  fireEvent.click(save());
  await waitFor(() => expect(run().disabled).toBe(false));
  expect(api.updateBackupSettings).toHaveBeenCalledWith(expect.objectContaining({ path: "/mnt/backup/new" }));
  expect(path.value).toBe("/mnt/backup/new");
});

it("saves backup time, copy count and retention through one action and retries only unsaved changes", async () => {
  vi.mocked(api.updatePlatformSetting).mockRejectedValueOnce(new Error("failed"));
  mount();
  await editEvent("15");
  fireEvent.change(await screen.findByLabelText(t("backupSettings.time")), { target: { value: "04:30" } });
  fireEvent.change(screen.getByLabelText(/Хранить/), { target: { value: "8" } });
  fireEvent.click(save());
  const dialog = await screen.findByRole("dialog");
  fireEvent.click(within(dialog).getByRole("button", { name: t("operations.settings.save") }));
  await screen.findByRole("alert");
  expect(api.updateBackupSettings).toHaveBeenCalledWith({ enabled: true, path: "/mnt/backup/sli", revision: "r1", time: "04:30", copies: 8 });
  fireEvent.click(save());
  await waitFor(() => expect(api.updatePlatformSetting).toHaveBeenCalledTimes(2));
  expect(api.updateBackupSettings).toHaveBeenCalledTimes(1);
  expect(screen.queryByRole("dialog")).toBeNull();
});

it.each([[false, false], [true, true]])("leaves data read-only for owner=%s preview=%s", async (owner, preview) => {
  access.platform_owner = owner;
  access.preview = preview;
  mount();
  expect((await events()).readOnly).toBe(true);
  expect((await screen.findByLabelText<HTMLInputElement>(t("backupSettings.path"))).readOnly).toBe(true);
  expect(screen.queryByRole("button", { name: t("backupRuns.run") })).toBeNull();
  expect(screen.queryByRole("button", { name: t("operations.settings.save") })).toBeNull();
  expect(api.backupSettings).not.toHaveBeenCalled();
});

it("shows an empty list with the same backup action and hides disabled workstation retention", async () => {
  vi.mocked(api.plugins).mockResolvedValue({ items: [{ plugin_id: "sli.workstations", enabled: false }] } as Awaited<ReturnType<typeof api.plugins>>);
  vi.mocked(api.backups).mockResolvedValue({ items: [], run: { status: "idle" } });
  mount();
  expect(await screen.findByText("Копий пока нет")).toBeTruthy();
  expect(run().disabled).toBe(false);
  expect(screen.queryByRole("spinbutton", { name: t("operations.retention.workstations") })).toBeNull();
});

it("shows inline validation errors for invalid retention days and backup inputs instead of silently disabling Save", async () => {
  mount();
  await editEvent("6");
  const eventInput = await events();
  expect(eventInput.getAttribute("aria-invalid")).toBe("true");
  expect(document.getElementById(eventInput.getAttribute("aria-describedby")!)?.textContent).toBe(
    t("pluginPage.invalid", { label: t("operations.retention.events") }),
  );
  const pathInput = await screen.findByLabelText<HTMLInputElement>(t("backupSettings.path"));
  const timeInput = screen.getByLabelText<HTMLInputElement>(t("backupSettings.time"));
  const copiesInput = screen.getByLabelText<HTMLInputElement>(/Хранить/);
  expect(pathInput.placeholder).toBe("/mnt/backup");
  expect(timeInput.placeholder).toBe("03:00");
  fireEvent.change(pathInput, { target: { value: "relative/path" } });
  fireEvent.change(timeInput, { target: { value: "25:00" } });
  fireEvent.change(copiesInput, { target: { value: "0" } });
  expect(document.getElementById(pathInput.getAttribute("aria-describedby")!)?.textContent).toBe(
    t("pluginPage.invalid", { label: t("backupSettings.path") }),
  );
  expect(document.getElementById(timeInput.getAttribute("aria-describedby")!)?.textContent).toBe(
    t("pluginPage.invalid", { label: t("backupSettings.time") }),
  );
  expect(document.getElementById(copiesInput.getAttribute("aria-describedby")!)?.textContent).toBe(
    t("pluginPage.invalid", { label: t("backupSettings.keep") }),
  );
  expect(save().disabled).toBe(true);
});

it("does not expose raw HTTP 403 prefix in access denied view", async () => {
  vi.mocked(api.bootstrap).mockResolvedValue({ effective_role: "viewer" } as Awaited<ReturnType<typeof api.bootstrap>>);
  mount();
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).not.toContain("HTTP 403");
});
