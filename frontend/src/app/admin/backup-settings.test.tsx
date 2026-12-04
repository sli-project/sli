// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, type BackupList, type BackupSettings } from "../../api/client";
import { t } from "../../i18n";
import { TimeZoneContext } from "../../shared/time-zone";
import { BackupSettingsSection } from "./backup-settings";

vi.mock("../../api/client", async (importOriginal) => {
  const original = await importOriginal<typeof import("../../api/client")>();
  return { ...original, api: { ...original.api, backupSettings: vi.fn(), updateBackupSettings: vi.fn(),
    backups: vi.fn(), runBackup: vi.fn() } };
});

const configured: BackupSettings = {
  enabled: false, path: "/mnt/example-backups", revision: "r1", storage_status: "ready",
};
const empty: BackupList = { items: [], run: { status: "idle" } };
const running = { status: "running", started_at_utc: "2026-12-04T10:12:00Z" } as const;
const completed: BackupList = {
  run: { status: "idle" },
  items: [
    { backup_id: "20261204T101200.000000Z", finished_at_utc: "2026-12-04T10:16:00Z",
      size_bytes: 4096, status: "created", verified_at_utc: null },
    { backup_id: "20261203T101200.000000Z", finished_at_utc: "2026-12-03T10:18:00Z",
      size_bytes: 2048, status: "created", verified_at_utc: "2026-12-03T11:00:00Z" },
  ],
};

function openSection() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(<QueryClientProvider client={client}>
    <TimeZoneContext.Provider value={{ timeZone: "UTC", setTimeZone: () => undefined }}>
      <BackupSettingsSection/>
    </TimeZoneContext.Provider>
  </QueryClientProvider>);
}

const runButton = () => screen.getByRole("button", { name: t("backupRuns.run") }) as HTMLButtonElement;

describe("Backups on the Storage page", () => {
  beforeEach(() => {
    vi.mocked(api.backupSettings).mockResolvedValue(configured);
    vi.mocked(api.backups).mockResolvedValue(empty);
    vi.mocked(api.runBackup).mockResolvedValue(running);
  });
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.resetAllMocks();
  });

  it("leaves the run action available when the schedule is off and the list is empty", async () => {
    openSection();
    await waitFor(() => expect(runButton().disabled).toBe(false));
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("disables capture without a folder and allows saving a folder with the timer still off", async () => {
    vi.mocked(api.backupSettings).mockResolvedValue({ ...configured, path: null, storage_status: "unconfigured" });
    vi.mocked(api.updateBackupSettings).mockResolvedValue(configured);
    openSection();
    await screen.findByRole("button", { name: t("backupRuns.run") });
    expect(runButton().disabled).toBe(true);
    expect(api.backups).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText(t("backupSettings.path")), { target: { value: configured.path } });
    fireEvent.click(screen.getByRole("button", { name: t("backupSettings.save") }));
    await waitFor(() => expect(api.updateBackupSettings).toHaveBeenCalledWith(
      { enabled: false, path: configured.path, revision: "r1" }, expect.anything(),
    ));
    await waitFor(() => expect(runButton().disabled).toBe(false));
  });

  it("shows the last failure using a localized reason", async () => {
    vi.mocked(api.backups).mockResolvedValue({ ...empty, run: {
      status: "failed", reason_code: "native_backup_root_insufficient_space",
      message: { code: "backupRuns.lowSpace", params: {} },
    } });
    openSection();
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe(t("backupRuns.failure", { reason: t("backupRuns.lowSpace") }));
    expect(runButton().disabled).toBe(false);
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("polls every five seconds while running and stops once the new copy appears", async () => {
    const tick = async (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
    vi.useFakeTimers();
    vi.mocked(api.backups).mockResolvedValueOnce(empty)
      .mockResolvedValueOnce({ items: [], run: running }).mockResolvedValueOnce(completed);
    openSection();
    await tick(25);
    expect(runButton().disabled).toBe(false);
    fireEvent.click(runButton());
    await tick(25);
    expect(runButton().disabled).toBe(true);
    expect(screen.getByRole("status").textContent).toContain("10:12");
    expect(api.backups).toHaveBeenCalledTimes(1);
    await tick(5000);
    expect(api.backups).toHaveBeenCalledTimes(2);
    await tick(5000);
    expect(api.backups).toHaveBeenCalledTimes(3);
    const rows = within(screen.getByRole("table")).getAllByRole("row");
    expect(within(rows[1]).getAllByRole("cell").map((cell) => cell.textContent)).toEqual([
      expect.stringContaining("04.12"), `4 ${t("operations.source.unit_kb")}`, t("table.noValue"), "",
    ]);
    expect(within(rows[2]).getAllByRole("cell")[2].textContent).toContain("03.12");
    expect(runButton().disabled).toBe(false);
    await tick(15000);
    expect(api.backups).toHaveBeenCalledTimes(3);
  });
});
