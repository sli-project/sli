import { expect, test } from "@playwright/test";
import { mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { BackupList } from "../../src/api/client";

const navigation = JSON.parse(readFileSync(new URL("../../../config/navigation_v3.json", import.meta.url), "utf8"));
const started = { status: "running", started_at_utc: "2026-12-04T10:12:00Z" } as const;
const copies: BackupList = {
  run: { status: "idle" },
  items: [
    { backup_id: "20261204T101200.000000Z", finished_at_utc: "2026-12-04T10:17:00Z",
      size_bytes: 3221225472, status: "created", verified_at_utc: null },
    { backup_id: "20261203T020000.000000Z", finished_at_utc: "2026-12-03T02:05:00Z",
      size_bytes: 2986344448, status: "created", verified_at_utc: "2026-12-03T03:24:00Z" },
    { backup_id: "20261202T020000.000000Z", finished_at_utc: "2026-12-02T02:04:00Z",
      size_bytes: 2770253905, status: "created", verified_at_utc: null },
  ],
};
const labels = {
  en: { run: "Back up now", running: "Creating backup · started at 10:12", size: "Size",
    failure: "Backup not created: the backup volume is low on space." },
  ru: { run: "Сделать копию сейчас", running: "Идёт создание копии · начато 10:12", size: "Размер",
    failure: "Копия не создана: на томе копий мало места." },
};

test.use({ viewport: { width: 1440, height: 900 },
  launchOptions: { executablePath: process.env.SLI_TEST_CHROMIUM_EXECUTABLE_PATH } });

for (const locale of ["en", "ru"] as const) {
  test(`owner can start a backup and see the outcome on Storage (${locale})`, async ({ page }) => {
    const label = labels[locale];
    let list: BackupList = { items: [], run: { status: "idle" } };
    const screenshotDir = process.env.SLI_TEST_BACKUP_SCREENS;
    if (screenshotDir) mkdirSync(screenshotDir, { recursive: true });

    await page.addInitScript((language) => {
      localStorage.setItem("sli.locale", language);
      localStorage.setItem("sli.theme", "light");
      localStorage.setItem("sli.timeZone", "UTC");
    }, locale);
    await page.route((url) => url.pathname.startsWith("/api/"), async (route) => {
      const request = route.request();
      const { pathname } = new URL(request.url());
      switch (pathname) {
        case "/api/v1/ui/bootstrap":
          return route.fulfill({ json: { api_version: "v1", effective_role: "admin",
            principal: { username: "fixture.owner", role: "admin" }, capabilities: ["operations.view"], navigation: [] } });
        case "/api/v1/access/effective":
          return route.fulfill({ json: { subject: { type: "user", id: 1, username: "fixture.owner", coarse_role: "admin" },
            platform_owner: true, capabilities: ["operations.view"], reports: [] } });
        case "/api/v1/platform-settings":
          return route.fulfill({ json: { items: [{ key: "server.timezone", value: "UTC" },
            { key: "ad.snapshot_history_days", value: "90" }] } });
        case "/api/v1/admin/backup-settings":
          return route.fulfill({ json: { enabled: true, path: "/mnt/example-backups", revision: "r1", storage_status: "ready" } });
        case "/api/v1/admin/backups":
          return route.fulfill({ json: list });
        case "/api/v1/admin/backups/run":
          expect(request.method()).toBe("POST");
          expect(request.postData()).toBeNull();
          list = { items: [], run: started };
          return route.fulfill({ status: 202, json: started });
        case "/api/v1/operations/overview":
          return route.fulfill({ json: { storage: { postgres_volume: {
            used_bytes: 73014444032, free_bytes: 201863462912,
          } } } });
        case "/api/v2/reports":
          return route.fulfill({ json: { contract_id: "sli.report-catalog.v2", items: [], navigation } });
        default:
          return route.fulfill({ json: { items: [] } });
      }
    });
    await page.goto("/app/operations");
    const section = page.locator("#backup");
    const run = section.getByRole("button", { name: label.run });
    const table = section.getByRole("table");
    const capture = async (state: string) => {
      if (screenshotDir) await section.screenshot({ path: join(screenshotDir, `backup-${state}-${locale}.png`),
        animations: "disabled", caret: "hide" });
    };

    await expect(run).toBeEnabled({ timeout: 15_000 });
    await expect(table).toHaveCount(0);
    await capture("empty");
    await run.click();
    await expect(run).toBeDisabled();
    await expect(section.getByRole("status")).toHaveText(label.running);
    await capture("running");

    list = copies;
    await expect(table.getByRole("row")).toHaveCount(4, { timeout: 10_000 });
    await expect(run).toBeEnabled();
    await expect(table.getByRole("columnheader", { name: label.size })).toBeVisible();
    await capture("list");

    await run.click();
    await expect(section.getByRole("status")).toHaveText(label.running);
    list = { ...copies, run: {
      status: "failed", reason_code: "native_backup_root_insufficient_space",
      message: { code: "backupRuns.lowSpace", params: {} },
    } };
    await expect(section.getByRole("alert")).toHaveText(label.failure, { timeout: 15_000 });
    await capture("failure");

    for (const width of [1440, 900]) {
      await page.setViewportSize({ width, height: 900 });
      const geometry = await section.evaluate((element) => {
        const button = element.querySelector<HTMLButtonElement>(".sli-ds-form__section-heading button")!;
        return { sectionWidth: element.clientWidth, contentWidth: element.scrollWidth,
          buttonHeight: button.getBoundingClientRect().height };
      });
      expect(geometry.contentWidth).toBeLessThanOrEqual(geometry.sectionWidth + 1);
      expect(geometry.buttonHeight).toBe(32);
    }
  });
}
