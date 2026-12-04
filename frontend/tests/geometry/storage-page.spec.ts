import { expect, test } from "@playwright/test";
import { mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const navigation = JSON.parse(readFileSync(new URL("../../../config/navigation_v3.json", import.meta.url), "utf8"));
const results = process.env.SLI_TEST_STORAGE_SCREENS;
const states = ["data", "changed", "confirm", "save-error", "no-copies", "no-rights", "workstations-off"] as const;
const retention = { "storage.event_retention_days": "14", "ad.snapshot_history_days": "365", "workstations.evidence_retention_days": "90" };
const backup = { enabled: true, path: "/mnt/backup/sli", time: "03:00", copies: 7, revision: "r1", storage_status: "ready" };
const list = { run: { status: "idle" }, items: [
  { backup_id: "20261204T030000.000000Z", finished_at_utc: "2026-12-04T03:00:00Z",
    size_bytes: 3221225472, status: "created", verified_at_utc: "2026-12-04T03:14:00Z" },
  { backup_id: "20261203T030000.000000Z", finished_at_utc: "2026-12-03T03:00:00Z",
    size_bytes: null, status: "failed", verified_at_utc: null, message: { code: "backupRuns.lowSpace", params: {} } },
  { backup_id: "20261202T030000.000000Z", finished_at_utc: "2026-12-02T03:00:00Z",
    size_bytes: 2986344448, status: "created", verified_at_utc: null },
] };

test.use({ viewport: { width: 1456, height: 900 },
  launchOptions: { executablePath: process.env.SLI_TEST_CHROMIUM_EXECUTABLE_PATH } });

for (const state of states) {
  test(`Storage geometry and Russian screenshot — ${state}`, async ({ page }) => {
    const owner = state !== "no-rights";
    if (results) mkdirSync(results, { recursive: true });
    await page.addInitScript(() => {
      localStorage.setItem("sli.locale", "ru");
      localStorage.setItem("sli.theme", "light");
      localStorage.setItem("sli.timeZone", "UTC");
    });
    await page.route(url => url.pathname.startsWith("/api/"), async route => {
      const request = route.request();
      switch (new URL(request.url()).pathname) {
        case "/api/v1/ui/bootstrap":
          return route.fulfill({ json: { effective_role: "admin", principal: { username: "fixture.admin", role: "admin" },
            capabilities: ["operations.view"] } });
        case "/api/v1/access/effective":
          return route.fulfill({ json: { subject: { type: "user", id: 1, username: "fixture.admin", coarse_role: "admin" },
            platform_owner: owner, capabilities: ["operations.view"], reports: [] } });
        case "/api/v1/operations/storage-retention": return route.fulfill({ json: retention });
        case "/api/v1/platform-settings": return route.fulfill({ json: { items: [{ key: "server.timezone", value: "UTC" }] } });
        case "/api/v1/plugins":
          return route.fulfill({ json: { items: [{ plugin_id: "sli.workstations", enabled: state !== "workstations-off" }] } });
        case "/api/v1/admin/backup-settings":
          if (request.method() === "PUT") return route.fulfill({ status: 400, json: { error: "native_backup_root_untrusted" } });
          return route.fulfill({ json: backup });
        case "/api/v1/operations/backup-settings":
          return route.fulfill({ json: { ...backup, revision: null } });
        case "/api/v1/admin/backups":
        case "/api/v1/operations/backups":
          return route.fulfill({ json: state === "no-copies" ? { ...list, items: [] } : list });
        case "/api/v1/operations/overview":
          return route.fulfill({ json: { storage: { places: [
            { place: "database", path: "/srv/sli-db", sli_bytes: 57 * 2 ** 30, free_bytes: 43 * 2 ** 30,
              total_bytes: 110 * 2 ** 30, forecast_days: 140 },
            { place: "inbox", path: "/var/lib/sli", mount_point: "/var", sli_bytes: 253 * 2 ** 20,
              free_bytes: 5.3 * 2 ** 30, total_bytes: 32 * 2 ** 30, forecast_days: 60 },
          ] } } });
        case "/api/v2/reports":
          return route.fulfill({ json: { contract_id: "sli.report-catalog.v2", items: [], navigation } });
        default: return route.fulfill({ json: { items: [] } });
      }
    });
    await page.goto("/app/operations");
    const storage = page.getByRole("table", { name: "Сроки хранения" });
    const copies = page.locator("#backup");
    const copyAction = copies.getByRole("button", { name: "Сделать копию сейчас" });
    await expect(storage).toBeVisible({ timeout: 15_000 });
    await expect(page.getByRole("table", { name: "Диски" }).getByText("57 ГБ")).toBeVisible();
    const copyFields = copies.locator(".sli-ds-form__inline-row");
    await expect(copyFields).toBeVisible();
    if (state === "no-copies") await expect(copies.getByText("Копий пока нет")).toBeVisible();
    else await expect(copies.getByText("Не создана: мало места")).toBeVisible();
    if (owner) await expect(copyAction).toBeEnabled();
    else {
      await expect(copyAction).toBeDisabled();
      await expect(copies.getByLabel("Каталог").first()).not.toBeEditable();
      await expect(page.getByRole("button", { name: "Сохранить", exact: true })).toHaveCount(0);
    }

    const workstation = storage.getByRole("spinbutton", { name: "Процессы и USB рабочих станций" });
    if (state === "workstations-off") await expect(workstation).toHaveCount(0);
    else await expect(workstation).toHaveValue("90");

    expect((await storage.boundingBox())?.width).toBeLessThanOrEqual(1100);
    expect((await copyFields.boundingBox())?.height).toBe(56);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(1456);
    for (const table of await page.getByRole("table").all()) {
      expect(await table.evaluate(element => {
        const outer = element.closest(".sli-ds-table")!;
        return outer.scrollWidth - outer.clientWidth;
      })).toBeLessThanOrEqual(1);
    }
    if (state === "changed" || state === "confirm") {
      await storage.getByRole("spinbutton", { name: "События журналов контроллеров домена" }).fill("30");
      await expect(storage.getByRole("button", { name: "Вернуть 14" })).toBeVisible();
      await expect(page.getByText("≈ 28 дней")).toBeVisible();
      if (state === "confirm") {
        await page.getByRole("button", { name: "Сохранить", exact: true }).click();
        await expect(page.getByRole("dialog").getByText("Диска /var хватит примерно на 28 дней.")).toBeVisible();
      }
    }
    if (state === "save-error") {
      await copies.getByLabel("Каталог").first().fill("/mnt/backup/new");
      await page.getByRole("button", { name: "Сохранить", exact: true }).click();
      await expect(page.getByRole("alert")).toContainText("/mnt/backup/new");
      await expect(copies.getByLabel("Каталог").first()).toHaveAttribute("aria-invalid", "true");
    }
    if (results) await page.screenshot({ path: join(results, `storage-${state}-ru.png`), animations: "disabled", caret: "hide", fullPage: true });
  });
}
