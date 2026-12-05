import { expect, test } from '@playwright/test';
import { mkdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const navigation = JSON.parse(readFileSync(new URL('../../../config/navigation_v3.json', import.meta.url), 'utf8'));
const screenshots = fileURLToPath(new URL('../../../.beta1_screens/', import.meta.url));

test.use({ launchOptions: { executablePath: process.env.SLI_TEST_CHROMIUM_EXECUTABLE_PATH } });

for (const width of [1440, 390]) test(`notification rules and add-rule form fit ${width}px`, async ({ page }) => {
  await page.setViewportSize({ width, height: 900 });
  await page.addInitScript(() => { localStorage.setItem('sli.locale', 'ru'); localStorage.setItem('sli.theme', 'light'); });
  const unmatched: string[] = [];
  const principal = { type: 'user', id: 1, username: 'fixture-admin', role: 'admin', coarse_role: 'admin' };
  const capabilities = ['access.manage', 'operations.view'];
  const channel = { revision: 1, updated_at: '2026-12-03T00:00:00Z' };
  const rule = { ...channel, owner_user_id: 1, recipient_user_id: 1, channel: 'telegram', enabled: true };
  const fixtures: Record<string, unknown> = {
    '/api/v1/ui/bootstrap': { api_version: 'v1', effective_role: 'admin', principal, capabilities, navigation: [] },
    '/api/v1/access/effective': { subject: principal, platform_owner: true, capabilities, reports: [] },
    '/api/diagnostics/overview': { status: 'ok' },
    '/api/v2/reports': { contract_id: 'sli.report-catalog.v2', navigation, items: [] },
    '/api/v1/overview': {},
    '/api/v1/setup/status': { domains: [] },
    '/api/v1/notification-channels/workspace': {
      channels: [
        { ...channel, kind: 'smtp', enabled: false, tls_mode: 'starttls', state: 'not_configured', minimum_severity: 'low' },
        { ...channel, kind: 'telegram', enabled: true, tls_mode: 'tls', state: 'configured', minimum_severity: 'high' },
      ],
      subscriptions: [
        { ...rule, id: 'security-rule', object_kind: 'semantic_finding' },
        { ...rule, id: 'health-rule', object_kind: 'system_status' },
      ],
      counts: { total: 0, accepted: 0, errors: 0, waiting: 0, other: 0, new_count: null },
      items: [], has_more: false, next_cursor: null, can_configure: true,
    },
    '/api/v1/notification-channels/smtp/setup/status': {
      host: '', port: 587, username: '', sender: '', enabled: false, secret_set: false, self_user_id: 1,
      needs_save: false, recipients: [{ user_id: 1, mailbox: '' }], revision: 1, tls_mode: 'starttls',
    },
    '/api/v1/notification-channels/telegram/setup/status': { secret_set: true, chat_bound: true, chat_name: 'Дежурный администратор' },
  };
  await page.route((url) => url.pathname.startsWith('/api/'), async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path in fixtures) return route.fulfill({ json: fixtures[path] });
    unmatched.push(path);
    await route.fulfill({ status: 501, json: { error: 'unmocked_rules_request' } });
  });

  await page.goto('/app/notifications?tab=rules');
  const table = page.getByRole('table', { name: 'Правила' });
  await expect(table.getByText('Дежурный администратор').first()).toBeVisible({ timeout: 30_000 });
  const add = page.getByRole('button', { name: 'Добавить правило' });
  expect(await add.evaluate((button) => button.getBoundingClientRect().height)).toBe(32);
  const metrics = await table.evaluate((element) => {
    const row = element.querySelector('tbody tr');
    return { width: element.getBoundingClientRect().width, row: row?.getBoundingClientRect().height, viewport: document.documentElement.clientWidth };
  });
  console.log(`Rules at ${width}px`, metrics);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  const capture = width === 1440 && process.env.SLI_UX3_SCREENSHOTS === '1';
  if (capture) {
    mkdirSync(screenshots, { recursive: true });
    await page.screenshot({ path: `${screenshots}notification-rules.png` });
  }

  await add.click();
  const drawer = page.getByRole('dialog', { name: 'Добавить правило' });
  const channelTrigger = drawer.locator('#notify-binding-channel');
  await expect(channelTrigger).toHaveText('Telegram');
  await channelTrigger.click();
  await expect(page.getByRole('option', { name: 'Почта · не подключён' })).toBeDisabled();
  await page.keyboard.press('Escape');
  await drawer.locator('#notify-binding-what').click();
  await page.getByRole('option', { name: 'Сбои SLI и агентов' }).click();
  await expect(drawer.getByText('Важность от')).toHaveCount(0);
  await drawer.locator('#notify-recipient').click();
  await page.getByRole('option', { name: 'Дежурный администратор' }).click();
  expect(await drawer.evaluate((element) => element.scrollWidth <= element.clientWidth)).toBe(true);
  if (capture) await page.screenshot({ path: `${screenshots}notification-add-rule.png` });
  expect(unmatched).toEqual([]);
});
