import { expect, test } from '@playwright/test';
import type { AgentItem } from '../../src/api/client';
import { readFileSync } from 'node:fs';

const navigation = JSON.parse(readFileSync(new URL('../../../config/navigation_v3.json', import.meta.url), 'utf8'));

test.use({ viewport: { width: 1440, height: 900 }, launchOptions: { executablePath: process.env.SLI_TEST_CHROMIUM_EXECUTABLE_PATH } });

test('agents list, computer card and registration panel', async ({ page }, testInfo) => {
  const observed = new Date().toISOString();
  const items: AgentItem[] = Array.from({ length: 20 }, (_, index) => ({
    id: `00000000-0000-4000-8000-${String(index + 1).padStart(12, '0')}`,
    host_id: `00000000-0000-4000-8001-${String(index + 1).padStart(12, '0')}`,
    host_name: `dc${index + 1}.example.test`, status: index === 19 ? 'disabled' : 'active', last_seen: observed,
    windows_product_type: index === 3 ? 'WinNT' : 'LanmanNT',
    machine_role: index === 3 ? 'workstation' : 'domain_controller',
    agent_version: index === 1 ? '26.0.185' : '26.0.136',
    update: index === 0 ? { status: 'updating', version: '26.0.185', reason: null }
      : index === 1 ? { status: 'updated', version: '26.0.185', reason: null }
      : index === 2 ? { status: 'failed', version: '26.0.185', reason: 'agent_update_verification_failed' } : null,
    assigned_modules: index === 3 ? [{ module_id: 'sli.workstations', enabled: true, config: {} }] : [
      { module_id: 'sli.windows.ad-dc', enabled: true, config: { channels: { Security: true } } },
      { module_id: 'sli.ad-snapshot', enabled: true, config: { schedule: { hours: [6, 18], timezone: 'UTC' } } },
      { module_id: 'sli.gpo-snapshot', enabled: true, config: { schedule: { hours: [8], timezone: 'UTC' } } },
    ],
    policy_revision: 2, applied_policy_revision: 2, applied_collection_state: 'active',
    collection_policy: { state: 'active', interval_seconds: 60, batch_size: 32, rate_limit_per_minute: 120, spool_max_bytes: 67108864, manage_windows_audit: true },
    certificates: [{ serial: String(index).repeat(40), fingerprint: 'a'.repeat(64), not_after: '2030-01-01T00:00:00Z', revoked_at: null }], rights_probe: {},
    windows_audit: { policy_revision: 2, reported_at: observed, command_line_enabled: false, management_state: index === 0 ? 'blocked' : 'applied',
      families: { [index === 3 ? 'logons' : 'domain_controller']: { state: index === 0 ? 'managed_by_gpo' : 'missing', required: [
        { guid: 'fixture-logon', subcategory: 'logon', state: index === 0 ? 'managed_by_gpo' : 'missing',
          success: true, failure: true, actual_success: true, actual_failure: false, detections: index === 0 ? [1, 2, 5] : [],
          policy_name: index === 0 ? 'Audit Policy' : null },
        { guid: 'fixture-logoff', subcategory: 'logoff', state: 'ok', success: true, failure: false, actual_success: true, actual_failure: false },
      ], non_security_channels: [] } } },
    policy_audit: Array.from({ length: 5 }, (_, entry) => ({
      id: 5 - entry, action: 'policy_ack', actor: `agent:00000000-0000-4000-8000-${String(index + 1).padStart(12, '0')}`,
      occurred_at: observed, details: { revision: 2 },
    })),
  }));
  await page.addInitScript(() => { localStorage.setItem('sli.locale', 'ru'); localStorage.setItem('sli.theme', 'light'); });
  const serverUrl = 'https://agents.example.test/';
  const downloadPath = '/api/v1/admin/agent-install-package/download';
  const revision = '00000000000040008000000000000001';
  const fileName = 'SLI-Agent-agents.example.test-26.0.185.msi';
  const unexpected: string[] = [];
  await page.route(url => url.pathname.startsWith('/api/'), async route => {
    const path = new URL(route.request().url()).pathname;
    let body: unknown;
    if (path === '/api/v1/ui/bootstrap') body = { api_version: 'v1', effective_role: 'admin', principal: { username: 'fixture-admin', role: 'admin' }, capabilities: ['access.manage'], navigation: [] };
    else if (path === '/api/v1/access/effective') body = { subject: { type: 'user', id: 1, username: 'fixture-admin' }, platform_owner: true, capabilities: ['access.manage'], reports: [] };
    else if (path === '/api/v2/reports') body = { contract_id: 'sli.report-catalog.v2', navigation, items: [] };
    else if (path === '/api/v1/overview') body = {};
    else if (path === '/api/v1/setup/status') body = { domains: [] };
    else if (path === '/api/v1/admin/agents') body = { items };
    else if (path === '/api/v1/admin/agent-install-package' && route.request().method() === 'GET')
      body = { server_url: serverUrl, package_url: `${downloadPath}?revision=${revision}`, sha256: 'a'.repeat(64) };
    else if (path === downloadPath && new URL(route.request().url()).searchParams.get('revision') === revision) {
      await route.fulfill({ contentType: 'application/octet-stream',
        headers: { 'Content-Disposition': `attachment; filename="${fileName}"` }, body: 'synthetic MSI' });
      return;
    }
    else if (path === '/api/v1/admin/agents/file-audit') { await route.fulfill({ status: 404, json: { error: 'not_found' } }); return; }
    else { unexpected.push(path); await route.fulfill({ status: 501, json: { error: 'unmocked_agent_request' } }); return; }
    await route.fulfill({ json: body });
  });
  await page.goto('/app/agents');
  const table = page.getByRole('table', { name: 'Агенты' });
  await expect(table.getByText('dc1.example.test', { exact: true })).toBeVisible({ timeout: 20000 });
  for (const value of ['26.0.136 · Обновляется до 26.0.185', '26.0.185 · Обновлён', '26.0.136 · Не удалось: проверка MSI не пройдена']) {
    const version = table.getByRole('cell', { name: value, exact: true });
    await expect(version).toBeVisible();
    expect(await version.evaluate(cell => cell.scrollWidth <= cell.clientWidth), value).toBe(true);
  }
  const dcRow = table.getByRole('row').filter({ has: page.getByRole('cell', { name: 'dc1.example.test', exact: true }) });
  await expect(dcRow.getByRole('cell', { name: 'Управляется групповой политикой · Audit Policy', exact: true })).toBeVisible();
  const auditIssue = dcRow.getByRole('cell', { name: 'Включите аудит в политике домена', exact: true });
  await expect(auditIssue).toBeVisible();
  expect(await auditIssue.evaluate(cell => cell.scrollWidth <= cell.clientWidth)).toBe(true);
  await expect(table.locator('tbody details')).toHaveCount(0);
  const measurements = await table.evaluate(table => {
    const rows = [...table.querySelectorAll('tbody tr')];
    const header = document.querySelector('main .sli-ds-header');
    const filters = document.querySelector('main .sli-ds-filters');
    return {
      rowHeight: rows[0].getBoundingClientRect().height,
      columns: table.querySelectorAll('thead th').length,
      wordsAboveTable: `${header?.textContent} ${filters?.textContent}`.split(/\s+/).filter(Boolean).length,
      firstRowTop: rows[0].getBoundingClientRect().top,
      visibleRows: rows.filter(row => row.getBoundingClientRect().bottom <= innerHeight).length,
    };
  });
  console.log('Agents 1440x900:', measurements);
  expect(measurements.rowHeight).toBeLessThanOrEqual(30);
  expect(measurements.columns).toBeLessThanOrEqual(7);
  expect(measurements.wordsAboveTable).toBeLessThanOrEqual(30);
  expect(measurements.firstRowTop).toBeLessThanOrEqual(300);
  expect(measurements.visibleRows).toBeGreaterThanOrEqual(14);
  await page.screenshot({ path: testInfo.outputPath('agents-list.png') });
  await page.setViewportSize({ width: 1920, height: 1080 });
  for (const [host, fixtureRole, roleName] of [
    ['dc1.example.test', 'dc', 'Контроллер домена'], ['dc4.example.test', 'workstation', 'Рабочая станция'],
  ]) {
    await table.getByText(host, { exact: true }).click();
    const card = page.getByRole('dialog', { name: host });
    for (const name of ['Состояние', 'Сбор событий', 'Аудит Windows', 'Действия']) {
      await expect(card.getByRole('heading', { name, exact: true })).toHaveCount(1);
    }
    await expect(card.getByRole('definition').filter({ hasText: roleName })).toBeVisible();
    if (fixtureRole === 'dc') {
      await expect(card.getByRole('checkbox', { name: 'Настраивать аудит автоматически' })).toBeChecked();
      await expect(card.getByText('Задаёт групповая политика Audit Policy', { exact: true })).toHaveCount(1);
      await expect(card.getByRole('heading', { name: 'Снимки', exact: true })).toHaveCount(1);
      await expect(card.getByRole('button', { name: /06:00, 18:00 · UTC/ })).toHaveCount(1);
      await expect(card.getByRole('button', { name: /08:00 · UTC/ })).toHaveCount(1);
    }
    const audit = card.getByRole('table', { name: 'Аудит Windows' });
    await expect(audit.getByRole('columnheader')).toHaveText(['Подкатегория', 'Сейчас', 'Нужно']);
    const row = audit.getByRole('row').nth(1);
    await expect(row.getByRole('img', { name: 'Отличается от требования' })).toBeVisible();
    await expect(audit.getByRole('button', { name: 'Настроено правильно: 1' })).toBeVisible();
    await expect(card.getByRole('button', { name: 'История', expanded: false })).toBeVisible();
    await expect(card.getByRole('button', { name: 'Технические сведения', expanded: false })).toBeVisible();
    await expect(card).not.toContainText(/00000000-|Запрошено:|подтверждено:|agent:|SHA-256/);
    const width = (await card.boundingBox())!.width;
    const rowHeight = (await row.boundingBox())!.height;
    const minColumn = await audit.getByRole('columnheader').evaluateAll((headers) => Math.min(...headers.map(header => header.getBoundingClientRect().width)));
    const overflows = await row.getByRole('cell').evaluateAll((cells) => cells.some(cell => cell.scrollWidth > cell.clientWidth));
    console.log('Agent card 1920x1080', fixtureRole, { width, rowHeight, minColumn, columns: 3 });
    expect(width).toBeGreaterThanOrEqual(960);
    expect(rowHeight).toBeLessThanOrEqual(40);
    expect(minColumn).toBeGreaterThanOrEqual(100);
    expect(overflows).toBe(false);
    await page.screenshot({ path: testInfo.outputPath(`${fixtureRole}-after.png`) });
    await row.getByRole('button').click();
    await expect(audit.getByText(/auditpol \/set/)).toBeVisible();
    await expect(audit.getByRole('button', { name: 'Скопировать', exact: true })).toBeVisible();
    await card.getByRole('button', { name: 'История' }).click();
    await expect(card.getByText(/Агент применил настройки.*×5/)).toBeVisible();
    await expect(card).not.toContainText('agent:');
    await page.keyboard.press('Escape');
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.getByRole('button', { name: 'Отключённые 1', exact: true }).click();
  await expect(table.getByText('dc20.example.test')).toBeVisible();
  await page.getByRole('button', { name: 'Все 19', exact: true }).click();
  await expect(table.getByText('dc20.example.test')).toHaveCount(0);
  await page.getByRole('button', { name: 'Добавить агента', exact: true }).click();
  const panel = page.getByRole('dialog', { name: 'Добавить агента', exact: true });
  const address = panel.getByRole('textbox', { name: 'Адрес сервера для агентов' });
  const download = panel.getByRole('button', { name: 'Скачать агент для Windows', exact: true });
  const limit = panel.getByRole('spinbutton', { name: 'Максимум компьютеров' });
  await expect(address).toHaveValue(serverUrl);
  await expect(download).toBeEnabled();
  const [installer] = await Promise.all([page.waitForEvent('download'), download.click()]);
  expect(installer.suggestedFilename()).toBe(fileName);
  await expect(limit).toBeHidden();
  await panel.getByRole('button', { name: 'Дополнительно', exact: true }).click();
  await panel.getByRole('button', { name: 'Ограничения регистрации', exact: true }).click();
  await expect(limit).toBeVisible();
  await expect(limit).toHaveValue('');
  await page.screenshot({ path: testInfo.outputPath('agents-add.png') });
  expect(unexpected).toEqual([]);
});
