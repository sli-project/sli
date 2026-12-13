// @vitest-environment jsdom
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, type BackupList, type BackupSettings } from "../../api/client";
import { t } from "../../i18n";
import { TimeZoneContext } from "../../shared/time-zone";
import { BackupSettingsSection } from "./backup-settings";

vi.mock("../../api/client", async (importOriginal) => {
  const original = await importOriginal<typeof import("../../api/client")>();
  return { ...original, api: { ...original.api, backupSettings: vi.fn(), updateBackupSettings: vi.fn(),
    backups: vi.fn(), readStorageBackups: vi.fn(), runBackup: vi.fn() } };
});

const configured: BackupSettings = {
  enabled: false, path: "/var/backups/sli/sli-regular-backups", revision: "r1", storage_status: "ready", time: "03:00", copies: 7,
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

function Section({ canEdit }: { canEdit: boolean }) {
  const query = useQuery({ queryKey: ["backup-settings", true], queryFn: () => api.backupSettings() });
  return <BackupSettingsSection canEdit={canEdit} saving={false} dirty={false} query={query}
    fields={{ path: query.data?.path ?? "", time: query.data?.time ?? "", copies: String(query.data?.copies ?? ""), enabled: false }}
    onChange={() => undefined}/>;
}

function openSection(canEdit = true) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(<QueryClientProvider client={client}>
    <TimeZoneContext.Provider value={{ timeZone: "UTC", setTimeZone: () => undefined }}>
      <Section canEdit={canEdit}/>
    </TimeZoneContext.Provider>
  </QueryClientProvider>);
}

const runButton = () => screen.getByRole("button", { name: t("backupRuns.run") }) as HTMLButtonElement;

describe("Backups on the Storage page", () => {
  beforeEach(() => {
    vi.mocked(api.backupSettings).mockResolvedValue(configured);
    vi.mocked(api.backups).mockResolvedValue(empty);
    vi.mocked(api.readStorageBackups).mockResolvedValue(empty);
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
    expect(screen.getByLabelText<HTMLInputElement>(t("backupSettings.path")).value).toBe(configured.path);
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("hides the run action for a user without edit rights", async () => {
    openSection(false);
    expect((await screen.findByLabelText<HTMLInputElement>(t("backupSettings.path"))).readOnly).toBe(true);
    expect(screen.queryByRole("button", { name: t("backupRuns.run") })).toBeNull();
  });

  it("shows the existing load error when the backup directory is unavailable", async () => {
    vi.mocked(api.backupSettings).mockResolvedValue({ ...configured, storage_status: "unavailable" });
    openSection();
    expect((await screen.findByRole("alert")).textContent).toContain(t("backupSettings.loadError"));
    expect(runButton().disabled).toBe(true);
    expect(screen.getByLabelText<HTMLInputElement>(t("backupSettings.path")).value).toBe(configured.path);
    expect(screen.queryByText(t("backupRuns.empty"))).toBeNull();
  });

  it("disables capture and skips the list request without a folder", async () => {
    vi.mocked(api.backupSettings).mockResolvedValue({ ...configured, path: null, storage_status: "unconfigured" });
    openSection();
    await screen.findByRole("button", { name: t("backupRuns.run") });
    expect(runButton().disabled).toBe(true);
    expect(api.backups).not.toHaveBeenCalled();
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

  it("shows today's timeout alongside an older failure and a newer successful copy", async () => {
    const historicalFailure = {
      ...completed.items[1], size_bytes: null, status: "failed" as const, verified_at_utc: null,
      message: { code: "backupRuns.lowSpace", params: {} },
    };
    vi.mocked(api.backups).mockResolvedValue({ items: [completed.items[0], historicalFailure], run: {
      status: "failed", reason_code: "operation_deadline_exceeded",
      message: { code: "backupRuns.deadline", params: {} },
    } });
    openSection();
    expect((await screen.findByRole("alert")).textContent)
      .toBe(t("backupRuns.failure", { reason: t("backupRuns.deadline") }));
    expect(within(await screen.findByRole("table")).getByText(t("backupRuns.rowLowSpace"))).toBeTruthy();
  });

  it("shows a failed run with its receipt once in the results table", async () => {
    const message = { code: "backupRuns.lowSpace", params: {} };
    vi.mocked(api.backups).mockResolvedValue({
      items: [{ ...completed.items[0], size_bytes: null, status: "failed", message }],
      run: { status: "failed", backup_id: completed.items[0].backup_id,
        reason_code: "native_backup_root_insufficient_space", message },
    });
    openSection();
    expect(within(await screen.findByRole("table")).getByText(t("backupRuns.rowLowSpace"))).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("marks a damaged copy in the verification column", async () => {
    vi.mocked(api.backups).mockResolvedValue({ ...empty, items: [{
      ...completed.items[0], size_bytes: null, status: "failed",
      message: { code: "backupRuns.integrity", params: {} },
    }] });
    openSection();
    const row = within(await screen.findByRole("table")).getAllByRole("row")[1];
    expect(within(row).getByText(t("backupRuns.rowIntegrity"))).toBeTruthy();
    expect(within(row).getByText(t("table.noValue"))).toBeTruthy();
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
      expect.stringContaining("04.12"), `4 ${t("operations.source.unit_kb")}`, t("table.noValue"),
    ]);
    expect(within(rows[2]).getAllByRole("cell")[2].textContent).toContain("03.12");
    expect(screen.getByLabelText<HTMLInputElement>(t("backupSettings.path")).placeholder).toBe("/mnt/backup");
    expect(screen.getByLabelText<HTMLInputElement>(t("backupSettings.time")).placeholder).toBe("03:00");
    expect(runButton().disabled).toBe(false);
    await tick(15000);
    expect(api.backups).toHaveBeenCalledTimes(3);
  });
});
