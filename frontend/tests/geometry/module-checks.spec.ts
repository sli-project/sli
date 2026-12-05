import { expect, test } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const readJson = (path: string) => JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), 'utf8'));
const navigation = readJson('config/navigation_v3.json');
const modules = ['sli.ad', 'sli.file-audit', 'sli.workstations'];
const examples: Record<string, number> = {
  'semantic.qw.password-brute-force': 9,
  'semantic.qw.file-acl-broad-write': 2,
};

test.use({ viewport: { width: 1456, height: 900 },
  launchOptions: { executablePath: process.env.SLI_TEST_CHROMIUM_EXECUTABLE_PATH } });

for (const id of modules) test(`${id} Checks share a grid at 1456px`, async ({ page }, info) => {
  const { settings, rules } = readJson(`config/plugin_settings_schema/${id}.settings.json`);
  const principal = { type: 'user', id: 1, username: 'fixture-admin', role: 'admin', coarse_role: 'admin' };
  const capabilities = ['access.manage', 'operations.view'];
  const fixtures: Record<string, unknown> = {
    '/api/v1/ui/bootstrap': { api_version: 'v1', effective_role: 'admin', principal, capabilities, navigation: [] },
    '/api/v1/access/effective': { subject: principal, platform_owner: true, capabilities, reports: [] },
    '/api/v2/reports': { contract_id: 'sli.report-catalog.v2', navigation: { ...navigation, modules_preview: true }, items: [] },
    '/api/v1/overview': {},
    '/api/v1/setup/status': { domains: [] },
    '/api/v1/plugins': { can_manage: true, items: modules.map(plugin_id => ({
      plugin_id, installed: true, configured: true, enabled: true, component_runtime: 'running', status: { state: 'ready' },
    })) },
    [`/api/plugins/${id}/settings`]: { plugin_id: id, schema: settings, rules, values: {}, sources: {} },
    '/api/v1/platform-settings': { items: [{ key: 'security.working_time',
      value: JSON.stringify({ timezone: 'UTC', weekdays: [0, 1, 2, 3, 4], start: '09:00', end: '18:00' }) }] },
  };
  await page.addInitScript(() => { localStorage.setItem('sli.locale', 'ru'); localStorage.setItem('sli.theme', 'light'); });
  await page.route((url) => url.pathname.startsWith('/api/'), (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/v2/reports/security.problems/data') {
      const filtered_count = examples[url.searchParams.get('rule_code') ?? ''] ?? 0;
      return route.fulfill({ json: { state: filtered_count ? 'ok' : 'empty', filtered_count } });
    }
    if (url.pathname in fixtures) return route.fulfill({ json: fixtures[url.pathname] });
    return route.fulfill({ status: 501, json: { error: 'unmocked_checks_request' } });
  });
  await page.goto(`/app/admin/plugins/${id}?tab=checks`);
  const checks = page.getByRole('list', { name: 'Проверки' });
  const rows = checks.getByRole('listitem');
  await expect(rows.first()).toBeVisible({ timeout: 30_000 });
  await expect(checks.getByText(/Открытых проблем: \d+/)).toHaveCount(await rows.count());
  const grid = await rows.evaluateAll(items => items.map(row => {
    const cells = Array.from(row.children);
    const track = row.querySelector('.sli-ds-switch__track')!;
    return {
      columns: cells.map(cell => cell.getBoundingClientRect().left),
      switchX: track.getBoundingClientRect().left,
      switchHeight: track.parentElement!.getBoundingClientRect().height,
      height: row.getBoundingClientRect().height,
      overflow: row.scrollWidth > row.clientWidth || cells.some(cell => cell.scrollWidth > cell.clientWidth),
    };
  }));
  for (const row of grid) {
    expect(row.columns).toEqual(grid[0].columns);
    expect(row.switchX).toBe(grid[0].switchX);
    expect(row.switchHeight).toBe(32);
    expect(row.overflow).toBe(false);
  }
  const documentWidth = await page.evaluate(() => document.documentElement.scrollWidth);
  expect(documentWidth).toBeLessThanOrEqual(1456);
  console.log(`${id} at 1456px: document ${documentWidth}px, switch x=${grid[0].switchX}px, rows ${grid.map(row => row.height).join(', ')}px`);
  await page.screenshot({ path: info.outputPath(`${id}-checks-ru-1456.png`), animations: 'disabled' });
});
