import { expect, test, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';

const readJson = (path: string) => JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), 'utf8'));
const navigation = readJson('config/navigation_v3.json');
const definition = readJson('server-dotnet/src/Sli.Server/Reporting/V2/report-definitions.json')
  .find((item: { key: string }) => item.key === 'workstations.overview');
const observed = '2026-12-17T08:00:00Z';
const station = {
  station_id: 'ws-example-001', agent_id: '00000000-0000-4000-8000-000000000001',
  display_name: 'WS-EXAMPLE-001', host_name: 'WS-EXAMPLE-001', domain_id: 1, domain_name: 'example.test',
  server_id: 1, source_instance_id: '00000000-0000-4000-8000-000000000002', operating_system: 'Windows 11 Pro',
  collection_state: 'enabled', last_seen_utc: observed, online: true, ip_address: '192.0.2.10',
  bl: 'ok', df: 'ok', sb: 'ok', fw: 'ok', ac: 'ok', bitlocker_volumes: [], ad_privileged_user: null,
  remote_sessions_active: 0, audited_folders_count: 0, unwanted_software_count: 0, audit_status: 'applied',
  gpo_conflict: false, queue_mb: 0,
};
const controls = {
  state: 'ok',
  posture_summary: { period: '24h', from_utc: observed, to_utc: observed, total_stations: 1, online_stations: 1 },
  fleet_posture: [station], remote_sessions: [], fleet_software: [], unwanted_categories: [],
  folder_audits: { targets: [], events: [] }, hardware_usb: { hardware_changes: [], usb_events: [] },
  promoted_signals: [],
};

const texts = {
  ru: { tab: /Контроль и сбор/, folders: /Аудит папок на станциях/, add: '+ Поставить папку на аудит',
    title: 'Поставить папку на аудит на рабочей станции' },
  en: { tab: /Controls & Collection/, folders: /Station folder audits/, add: '+ Add folder to audit',
    title: 'Add workstation folder to audit' },
} as const;

async function openWindow(page: Page, locale: keyof typeof texts) {
  const principal = { type: 'user', id: 1, username: 'fixture-admin', role: 'admin', coarse_role: 'admin' };
  const capabilities = ['access.manage', 'operations.view', 'workstations.read'];
  const fixtures: Record<string, unknown> = {
    '/api/v1/ui/bootstrap': { api_version: 'v1', effective_role: 'admin', principal, capabilities, navigation: [] },
    '/api/v1/access/effective': { subject: principal, platform_owner: true, capabilities,
      reports: [{ report_key: 'workstations.overview', allowed: true }] },
    '/api/v2/reports': { contract_id: 'sli.report-catalog.v2', navigation: { ...navigation, modules_preview: true }, items: [] },
    '/api/v2/reports/workstations.overview': { ...definition, filter_options: {}, access: { allowed: true } },
    '/api/v2/reports/workstations.overview/data': {
      contract_id: 'sli.report-result.v2', report_key: 'workstations.overview', state: 'empty', items: [],
      has_more: false, next_cursor: null, filtered_count: 0, metrics: [], series: {}, coverage: {}, filter_options: {},
      limitations: [], window: { from_utc: observed, to_utc_exclusive: observed }, collections: {},
    },
    '/api/v2/reports/workstations.overview/controls': controls,
    '/api/v1/overview': {},
    '/api/v1/setup/status': { domains: [] },
    '/api/v1/admin/agents': { items: [] },
  };
  await page.addInitScript((value) => { localStorage.setItem('sli.locale', value); localStorage.setItem('sli.theme', 'dark'); }, locale);
  await page.route((url) => url.pathname.startsWith('/api/'), (route) => {
    const { pathname } = new URL(route.request().url());
    if (pathname in fixtures) return route.fulfill({ json: fixtures[pathname] });
    return route.fulfill({ status: 501, json: { error: 'unmocked_folder_audit_request' } });
  });
  await page.goto('/app/report/workstations.overview');
  const text = texts[locale];
  await page.getByRole('tab', { name: text.tab }).click({ timeout: 30_000 });
  await page.locator('label').filter({ hasText: text.folders }).click();
  await page.getByRole('button', { name: text.add }).click();
  const dialog = page.getByRole('dialog', { name: text.title });
  await expect(dialog).toBeVisible();
  return dialog;
}

test.use({ launchOptions: { executablePath: process.env.SLI_TEST_CHROMIUM_EXECUTABLE_PATH } });

for (const locale of ['ru', 'en'] as const) for (const width of [1000, 1366, 1600, 2000]) {
  test(`folder audit window keeps checkboxes and labels at ${width}px, ${locale}`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const dialog = await openWindow(page, locale);
    const measured = await dialog.evaluate((panel) => {
      const body = panel.querySelector('.sli-ds-modal__body')!;
      const tiles = Array.from(panel.querySelectorAll('input[type="checkbox"]'), (box) => {
        const tile = box.closest('.sli-ws-check-card')!;
        const bounds = box.getBoundingClientRect();
        const walker = document.createTreeWalker(tile, NodeFilter.SHOW_TEXT);
        let textRight = 0;
        for (let node = walker.nextNode(); node; node = walker.nextNode()) {
          const range = document.createRange();
          range.selectNodeContents(node);
          textRight = Math.max(textRight, range.getBoundingClientRect().right);
        }
        return { width: bounds.width, height: bounds.height, tileScroll: tile.scrollWidth, tileClient: tile.clientWidth,
          overflow: Math.round(textRight - tile.getBoundingClientRect().right) };
      });
      return { tiles, scroll: body.scrollWidth, client: body.clientWidth };
    });
    console.log(`${locale} ${width}px: checkbox ${measured.tiles.map((tile) => `${Math.round(tile.width)}x${Math.round(tile.height)}`).join(' ')}`
      + `; widest text overflow ${Math.max(...measured.tiles.map((tile) => tile.overflow))}px`
      + `; tiles ${measured.tiles.map((tile) => `${tile.tileScroll}/${tile.tileClient}`).join(' ')}`
      + `; body ${measured.scroll}/${measured.client}`);
    expect(measured.tiles).toHaveLength(4);
    for (const tile of measured.tiles) {
      expect.soft([tile.width, tile.height]).toEqual([16, 16]);
      expect.soft(tile.tileScroll).toBeLessThanOrEqual(tile.tileClient);
      expect.soft(tile.overflow).toBeLessThanOrEqual(0);
    }
    expect(measured.scroll).toBeLessThanOrEqual(measured.client);
  });
}
