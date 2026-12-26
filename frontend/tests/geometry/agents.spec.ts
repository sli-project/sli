import { expect, test } from '@playwright/test';
import type { FirewallAuditPlan, WorkstationAuditPlan } from '../../src/api/agent-audit-types';
import type { AgentInstallPackage, AgentItem } from '../../src/api/client';
import { readFileSync } from 'node:fs';
import { createTableViewFixture } from '../table-view-fixture';
import { observedEventAge } from './event-age-fixture';

const navigation = JSON.parse(readFileSync(new URL('../../../config/navigation_v3.json', import.meta.url), 'utf8'));

test.use({ viewport: { width: 1440, height: 900 }, launchOptions: { executablePath: process.env.SLI_TEST_CHROMIUM_EXECUTABLE_PATH } });

test('agents list, computer card and registration panel', async ({ page }, testInfo) => {
  const observed = new Date().toISOString();
  const items: AgentItem[] = Array.from({ length: 20 }, (_, index) => ({
    id: `00000000-0000-4000-8000-${String(index + 1).padStart(12, '0')}`,
    host_id: `00000000-0000-4000-8001-${String(index + 1).padStart(12, '0')}`,
    host_name: `dc${index + 1}.example.test`, status: index === 19 ? 'disabled' : 'active', last_seen: observed, checked_at_utc: observed, created_at: observed,
    windows_product_type: index === 3 ? 'WinNT' : 'LanmanNT',
    machine_role: index === 3 ? 'workstation' : 'domain_controller',
    agent_version: index === 1 ? '26.0.185' : '26.0.136',
    update: index === 0 ? { status: 'updating', version: '26.0.185', reason: null }
      : index === 1 ? { status: 'updated', version: '26.0.185', reason: null }
      : index === 2 ? { status: 'failed', version: '26.0.185', reason: 'agent_update_verification_failed' } : null,
    assigned_modules: index === 3 ? [{ module_id: 'sli.workstations', enabled: true, config: {} }] : [
      { module_id: 'sli.windows.ad-dc', enabled: true, config: { channels: { Security: true, System: true }, initial_read_hours: 24 } },
      { module_id: 'sli.ad-snapshot', enabled: true, config: { schedule: { hours: [6, 18], timezone: 'UTC' } } },
      { module_id: 'sli.gpo-snapshot', enabled: true, config: { schedule: { hours: [8], timezone: 'UTC' } } },
    ],
    policy_revision: 2, applied_policy_revision: 2, applied_collection_state: 'active',
    collection_policy: { state: 'active', interval_seconds: 60, batch_size: 32, rate_limit_per_minute: 120, spool_max_bytes: 67108864, manage_windows_audit: true },
    certificates: [{ serial: String(index).repeat(40), not_after: '2030-01-01T00:00:00Z', revoked_at: null }],
    rights_probe: index === 0 ? { last_result: { status: 'allowed', policy_revision: 2, reported_at: observed } } : {},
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
  let settings: AgentInstallPackage = { server_url: serverUrl, package_url: `${downloadPath}?revision=${revision}`, sha256: 'a'.repeat(64) };
  const unexpected: string[] = [];
  let probeRequests = 0;
  let finishProbe!: () => void;
  const probeRelease = new Promise<void>(resolve => { finishProbe = resolve; });
  const tableView = createTableViewFixture();
  await page.route(url => url.pathname.startsWith('/api/'), async route => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    const view = tableView(path, route.request().method(), () => route.request().postDataJSON());
    if (view) { await route.fulfill({ json: view }); return; }
    let body: unknown;
    if (path === '/api/v1/ui/bootstrap') body = { api_version: 'v1', effective_role: 'admin', principal: { username: 'fixture-admin', role: 'admin' }, capabilities: ['access.manage'], navigation: [] };
    else if (path === '/api/v1/access/effective') body = { subject: { type: 'user', id: 1, username: 'fixture-admin' }, platform_owner: true, capabilities: ['access.manage'], reports: [] };
    else if (path === '/api/diagnostics/overview') body = { status: 'ok' };
    else if (path === '/api/v2/reports') body = { contract_id: 'sli.report-catalog.v2', navigation, items: [] };
    else if (path === '/api/v1/overview') body = {};
    else if (path === '/api/v1/admin/agents/workstation-audit-plan' && route.request().method() === 'POST'
      && route.request().postDataJSON().defender_observation !== undefined) {
      body = { state: 'hidden' };
    }
    else if (path === '/api/v1/admin/agents/workstation-audit-plan' && route.request().method() === 'POST'
      && route.request().postDataJSON().sysmon_1 !== undefined) {
      body = { state: 'hidden' };
    }
    else if (path === '/api/v1/admin/agents/workstation-audit-plan' && route.request().method() === 'POST'
      && route.request().postDataJSON().sigma_4688 !== undefined) {
      body = { state: 'hidden' };
    }
    else if (path === '/api/v1/admin/agents/workstation-audit-plan' && route.request().method() === 'POST' && !url.search
      && route.request().postDataJSON().app_control === 'smb_client') {
      expect(route.request().postDataJSON()).toEqual({
        agent_id: items[3].id, expected_revision: 2, app_control: 'smb_client', action: 'inspect',
      });
      const provider = 'Microsoft-Windows-SMBClient', channel = provider + '/Security';
      body = { state: 'observed', revision: 2, channel, provider, subscribed: true, fresh_seconds: 900, observation: {
        channel, provider, enabled: true, event_version: 0, owner: 'managed_by_gpo', management: 'none', status: 'read',
        supported: [31017], observed_at: observed, from_utc: observed, events: [{ id: 31017, record: '83', at: observed }],
      } };
    }
    else if (path === '/api/v1/admin/agents/workstation-audit-plan' && route.request().method() === 'POST'
      && route.request().postDataJSON().app_control === 'outlook_ntlm') {
      expect(route.request().postDataJSON()).toEqual({
        agent_id: items[3].id, expected_revision: 2, app_control: 'outlook_ntlm', action: 'inspect',
      });
      const provider = 'Microsoft-Windows-NTLM', channel = provider + '/Operational';
      body = { state: 'observed', revision: 2, channel, provider, subscribed: true, fresh_seconds: 900, observation: {
        channel, provider, enabled: true, enhanced_logging: true, owner: 'managed_by_gpo', management: 'none', status: 'partial',
        supported: [4020, 4021], observed_at: observed, from_utc: observed, events: [
          { id: 4020, record: '81', at: observed, process_match: 'classic_path' },
          { id: 4021, record: '82', at: observed, process_match: 'new_name' },
        ],
      } };
    }
    else if (path === '/api/v1/admin/agents/workstation-audit-plan' && route.request().method() === 'POST'
      && route.request().postDataJSON().app_control === 'integrity') {
      const command = route.request().postDataJSON();
      expect(command.agent_id).toBe(items[3].id);
      expect(command.expected_revision).toBe(2);
      expect(['inspect', 'subscribe']).toContain(command.action);
      body = { state: 'observed', revision: 2, channel: 'Microsoft-Windows-CodeIntegrity/Operational',
        subscribed: false, can_probe: true, can_subscribe: true, can_apply: command.action === 'subscribe',
        plan_sha256: 'a'.repeat(64), fresh_seconds: 900, observation: {
          enabled: true, owner: 'managed_by_gpo', management: 'none', status: 'available',
          supported: [3076, 3077, 3089], observed_at: observed, from_utc: observed, events: [],
        } };
    }
    else if (path === '/api/v1/setup/status') body = { domains: [] };
    else if (path === '/api/v1/setup/event-age' && route.request().method() === 'GET'
      && url.searchParams.size === 1 && url.searchParams.get('agent_id') === items[0].id)
      body = observedEventAge(items[0].id, items[0].policy_revision, observed);
    else if (path === '/api/v1/admin/agents/rights-probe') {
      expect(route.request().method()).toBe('POST');
      expect(url.search).toBe('');
      expect(route.request().postDataJSON()).toEqual({ agent_id: items[0].id });
      probeRequests += 1;
      expect(probeRequests).toBe(1);
      await probeRelease;
      const reported = new Date(Math.max(Date.now(), Date.parse(observed) + 1)).toISOString();
      items[0].rights_probe = { last_result: {
        status: 'allowed', policy_revision: items[0].policy_revision, reported_at: reported,
      } };
      body = {};
    }
    else if (path === '/api/v1/admin/agents/dc-gaps' && route.request().method() === 'GET'
      && ['7', '30'].includes(url.searchParams.get('days') ?? '')) {
      const days = url.searchParams.get('days') === '30' ? 30 : 7;
      const end = url.searchParams.get('to') ?? observed;
      body = {
        days, from_utc: new Date(Date.parse(end) - days * 86_400_000).toISOString(), to_utc: end,
        supported: true, has_more: false, next_cursor: null,
        items: [{
          packet_id: '00000000-0000-4000-8020-000000000001', channel: 'Microsoft-Windows-PowerShell/Operational',
          observed_at_utc: null, received_at_utc: new Date(Date.parse(end) - 60_000).toISOString(),
          oversized_records: 1, read_error: true,
          transport_gap: true, bookmark_recovered: false, channel_reset: false,
        }],
      };
    }
    else if (path === '/api/v1/admin/agents/firewall-audit-plan' && route.request().method() === 'POST' && !url.search) {
      const request = route.request().postDataJSON();
      const agent = request.agent_id === items[3].id ? items[3] : items[0];
      const identity = { agent_id: agent.id, expected_revision: agent.policy_revision };
      expect(request).toEqual({ ...identity, action: 'inspect', groups: [] });
      body = {
        ...identity, plan_sha256: 'b'.repeat(64), can_apply: false, blocking_reason: 'agent_upgrade',
        workstation: agent.machine_role === 'workstation', current_groups: [], active_settings: [], checks: [], observed_at: null,
        settings_restored: true, safe_to_downgrade: true, older_collection_suspended: false, older_collection_suspended_after: false,
        added_event_ids: [], removed_event_ids: [], restore_required: false, can_restore: false, event_ids_after: [], settings_after: [],
      } satisfies FirewallAuditPlan;
    }
    else if (path === '/api/v1/admin/agents/workstation-audit-plan' && route.request().method() === 'POST' && !url.search) {
      expect(route.request().postDataJSON()).toEqual({
        agent_id: items[3].id, expected_revision: items[3].policy_revision, groups: [], command_line: null, restore: false,
      });
      body = {
        plan_sha256: 'c'.repeat(64), can_apply: false, blocking_reason: null, unavailable_groups: [],
        supports_group_removal: true,
        groups: [
          { group: 'logons', event_ids: [4624, 4625], unavailable: null, checks: [
            { name: 'logon', success: true, failure: true, actual_success: true, actual_failure: false, state: 'missing', policy_name: null },
          ] },
          { group: 'local_accounts', event_ids: [4720, 4722, 4725, 4726, 4781], unavailable: null, checks: [
            { name: 'user_account_management', success: true, failure: false, actual_success: true, actual_failure: false, state: 'ok', policy_name: null },
          ] },
        ],
        active_groups: ['local_accounts'], command_line: false, resulting_groups: ['local_accounts'], resulting_command_line: false, command_line_enabled: false,
        powershell: null, powershell_unavailable: 'not_admitted', observed_at: observed,
      } satisfies WorkstationAuditPlan;
    }
    else if (path === '/api/v1/admin/agents') body = { items: url.searchParams.has('agent_id')
      ? items.filter(item => item.id === url.searchParams.get('agent_id')) : items };
    else if (path === '/api/v1/admin/agent-install-package') {
      if (route.request().method() === 'POST') settings = { ...settings, ...route.request().postDataJSON() };
      body = settings;
    }
    else if (path === '/api/v1/admin/agent-console-tokens')
      body = { items: [1, 3, 5].map((connected, index) => ({ id: items[index].id, created_at: observed, expires_at: null,
        remaining: null, packaged: index === 0, connected })) };
    else if (path === '/api/v1/admin/agent-deployment-directory') body = { domains: [] };
    else if (['agent-group-tokens', 'agent-templates', 'agent-update-waves'].some(endpoint => path === '/api/v1/admin/' + endpoint)) body = { items: [] };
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
  for (const value of ['Обновляется до 26.0.185', 'Обновлён', 'Не удалось: проверка MSI не пройдена']) {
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
      clippedCells: rows.flatMap(row => [...row.cells]).filter(cell =>
        cell.scrollWidth > cell.clientWidth || cell.scrollHeight > cell.clientHeight).length,
    };
  });
  console.log('Agents 1440x900:', measurements);
  // This group includes both update progress and corrective actions.
  await expect(table.getByRole('columnheader')).toHaveText([
    'Компьютер', 'Версия', 'Состояние обновления', 'Роль', 'Состояние', 'Что сделать',
    'Последняя связь', 'Последние данные', 'Аудит Windows',
  ]);
  expect(measurements.columns).toBe(9);
  expect(measurements.wordsAboveTable).toBeLessThanOrEqual(30);
  expect(measurements.firstRowTop).toBeLessThanOrEqual(300);
  // Status and corrective-action cells wrap in standard density.
  expect(measurements.clippedCells).toBe(0);
  await page.screenshot({ path: testInfo.outputPath('agents-list.png') });
  await page.setViewportSize({ width: 1920, height: 1080 });
  for (const [host, fixtureRole, roleName] of [
    ['dc1.example.test', 'dc', 'Контроллер домена'], ['dc4.example.test', 'workstation', 'Рабочая станция'],
  ]) {
    await table.getByText(host, { exact: true }).click();
    const card = page.getByRole('dialog', { name: host });
    for (const name of ['Состояние', 'Сбор событий', 'Аудит Windows', 'История']) {
      await expect(card.getByRole('tab', { name, exact: true })).toHaveCount(1);
    }
    await expect(page).toHaveURL(new RegExp('/app/agents/' + items.find(item => item.host_name === host)!.id + '$'));
    await expect(card.getByRole('definition').filter({ hasText: roleName })).toBeVisible();
    await expect(card.getByRole('button', { name: 'Технические сведения', expanded: false })).toBeVisible();
    if (fixtureRole === 'dc') {
      expect(probeRequests).toBe(0);
      await expect(card.getByRole('definition').filter({ hasText: /доступ есть/ })).toHaveCount(0);
      await expect(card.getByRole('tab', { name: 'Состояние', exact: true })).toHaveAttribute('aria-selected', 'true');
      const gaps = card.getByRole('table', { name: 'Разрывы сбора' });
      const powerShell = gaps.getByRole('row').filter({ hasText: 'Microsoft-Windows-PowerShell/Operational' });
      await expect(powerShell).toHaveCount(1);
      await expect(powerShell.getByRole('cell').nth(2)).toHaveText('—');
      const reason = powerShell.getByRole('cell').nth(3);
      await expect(reason).toHaveText('Слишком большое событие пропущено, Ошибка чтения журнала, Разрыв доставки пакетов');
      await page.screenshot({ path: '.beta1_screens/after-card-status.png' });
      for (const [width, height] of [[1000, 900], [1366, 768], [1440, 900], [1600, 900]]) {
        await page.setViewportSize({ width, height });
        await reason.scrollIntoViewIfNeeded();
        const size = await reason.evaluate(async cell => {
          await document.fonts.ready;
          const box = cell.getBoundingClientRect();
          const text = document.createRange();
          text.selectNodeContents(cell);
          const lines = Array.from(text.getClientRects());
          const table = cell.closest('table')!;
          const scroll = table.parentElement!;
          const section = cell.closest('.sli-agent-dc-gaps')!;
          return {
            whiteSpace: getComputedStyle(cell).whiteSpace, lines: lines.length,
            textWidth: cell.scrollWidth, cellWidth: cell.clientWidth,
            clipped: cell.scrollWidth > cell.clientWidth + 1 || cell.scrollHeight > cell.clientHeight + 1
              || lines.some(line => line.left < box.left - 1 || line.right > box.right + 1
                || line.top < box.top - 1 || line.bottom > box.bottom + 1),
            overflow: table.getBoundingClientRect().width > scroll.clientWidth + 1
              || scroll.scrollWidth > scroll.clientWidth + 1 || section.scrollWidth > section.clientWidth + 1,
          };
        });
        console.log('DC gap reasons', width, size);
        expect(size.lines, 'No visible reasons at ' + width).toBeGreaterThan(0);
        expect(size.clipped, 'Clipped DC gap reasons at ' + width).toBe(false);
        expect(size.overflow, 'DC gap history horizontal overflow at ' + width).toBe(false);
        await page.screenshot({ path: testInfo.outputPath('dc-gap-history-' + width + '.png') });
      }
      await page.setViewportSize({ width: 1920, height: 1080 });
      await card.getByRole('tab', { name: 'Сбор событий' }).click();
      await card.getByRole('button', { name: 'Действия для ' + host, exact: true }).click();
      try {
        await page.getByRole('menuitem', { name: 'Проверить доступ', exact: true }).click();
        await expect.poll(() => probeRequests).toBe(1);
        await expect(card.getByRole('tab', { name: 'Состояние', exact: true })).toHaveAttribute('aria-selected', 'true');
        await expect(card.getByText('проверяется…', { exact: true })).toBeVisible();
        await expect(card.getByRole('definition').filter({ hasText: /доступ есть/ })).toHaveCount(0);
      } finally {
        finishProbe();
      }
      await expect(card.getByRole('definition').filter({ hasText: /доступ есть/ })).toBeVisible();
      await card.getByRole('tab', { name: 'Сбор событий' }).click();
      await expect(card.getByText('Каналы', { exact: true })).toHaveCount(1);
      await expect(card.getByRole('definition').filter({ hasText: /Security, System, Directory Service/ })).toBeVisible();
      await card.getByRole('button', { name: 'Изменить', exact: true }).click();
      await expect(card.getByRole('checkbox', { name: 'System', exact: true })).toBeChecked();
      await expect(card.getByText('Дополнительно', { exact: true })).toBeVisible();
      await expect(card.getByRole('button', { name: 'Сохранить', exact: true })).toHaveCount(1);
      await page.screenshot({ path: '.beta1_screens/after-card-collection.png' });
    }
    await card.getByRole('tab', { name: 'Аудит Windows' }).click();
    if (fixtureRole === 'dc') {
      const auditRegion = card.getByRole('region', { name: 'Аудит Windows' });
      const audit = auditRegion.getByRole('table', { name: 'Аудит Windows' });
      await expect(auditRegion.getByRole('table')).toHaveCount(1);
      await expect(auditRegion.getByRole('checkbox')).toHaveCount(0);
      await expect(auditRegion.getByText('Зачем', { exact: true })).toHaveCount(0);
      await expect(auditRegion.getByText('Состояние не подтверждено', { exact: true })).toHaveCount(0);
      await expect(audit.getByRole('columnheader')).toHaveText(['Группа', 'Что обнаруживает', 'Состояние', 'Включить или выключить']);
      await expect(auditRegion.getByRole('button', { name: 'Включить все' })).toBeVisible();
      await expect(auditRegion.getByText(/Включено \d+ из \d+/)).toBeVisible();
      await expect(auditRegion.getByText(/Проверено /)).toBeVisible();
      const firstRow = audit.getByRole('row').nth(1);
      await expect(firstRow).toContainText('Audit Policy');
      await expect(firstRow.getByRole('switch')).toBeDisabled();
      await expect(card).not.toContainText(/00000000-|Запрошено:|подтверждено:|agent:|SHA-256/);
      await expect(card.getByText('SMB-клиент', { exact: true })).toHaveCount(0);
      const rowHeight = (await firstRow.boundingBox())!.height;
      expect(rowHeight).toBeLessThanOrEqual(40);
      await page.screenshot({ path: testInfo.outputPath(`${fixtureRole}-after.png`) });
      await page.screenshot({ path: '.beta1_screens/after-card-audit.png' });
      await firstRow.click();
      await expect(audit.getByRole('group', { name: 'Входы и проверка паролей' })).toBeVisible();
      await page.screenshot({ path: '.beta1_screens/after-card-audit-expanded.png' });
      for (const viewportWidth of [1000, 1366, 1600]) {
        await page.setViewportSize({ width: viewportWidth, height: 900 });
        await expect(audit).toBeVisible();
        const hasHorizontalScroll = await auditRegion.evaluate(el => el.scrollWidth > el.clientWidth + 1);
        expect(hasHorizontalScroll, `DC audit horizontal overflow at ${viewportWidth}px`).toBe(false);
      }
      await page.setViewportSize({ width: 1920, height: 1080 });
    } else {
      const auditRegion = card.getByRole('region', { name: 'Аудит Windows' });
      const audit = auditRegion.getByRole('table', { name: 'Аудит Windows' });
      await expect(auditRegion.getByRole('table')).toHaveCount(1);
      await expect(auditRegion.getByRole('checkbox')).toHaveCount(0);
      await expect(auditRegion.getByText('Зачем', { exact: true })).toHaveCount(0);
      await expect(audit.getByRole('columnheader')).toHaveText(['Группа', 'Что обнаруживает', 'Состояние', 'Включить или выключить']);
      await expect(auditRegion.getByRole('button', { name: 'Включить все' })).toBeVisible();
      await expect(auditRegion.getByRole('button', { name: 'Вернуть как было' })).toBeVisible();
      await expect(auditRegion.getByText(/Включено \d+ из \d+/)).toBeVisible();
      await expect(auditRegion.getByText(/Проверено /)).toBeVisible();
      await expect(card.getByRole('button', { name: /Настроено правильно/ })).toHaveCount(0);
      await expect(card).not.toContainText(/00000000-|Запрошено:|подтверждено:|agent:|SHA-256/);
      const firstRow = audit.getByRole('row').nth(1);
      const width = (await card.boundingBox())!.width;
      const rowHeight = (await firstRow.boundingBox())!.height;
      console.log('Agent card 1920x1080', fixtureRole, { width, rowHeight, columns: 4 });
      expect(width).toBeGreaterThanOrEqual(960);
      expect(rowHeight).toBeLessThanOrEqual(40);
      await page.screenshot({ path: testInfo.outputPath(`${fixtureRole}-after.png`) });
    }
    if (fixtureRole === 'workstation') {
      await expect(card.locator('details')).toHaveCount(0);
      await expect(card.getByRole('heading', { name: 'Аудит брандмауэра Windows' })).toHaveCount(0);
      const audit = card.getByRole('table', { name: 'Аудит Windows' });
      await audit.getByText('AppLocker', { exact: true }).click();
      const section = card.locator('.sli-app-control-channel');
      await section.getByRole('button', { name: 'Подписаться на события' }).click();
      await expect(section.getByRole('button', { name: 'Подтвердить действие' })).toBeVisible();
      await expect(section.getByRole('button', { name: 'Включить журнал Windows' })).toHaveCount(0);
      await expect(section).toContainText('3089');
      await expect(card.locator('details')).toHaveCount(0);
      for (const width of [1440, 1024]) {
        await page.setViewportSize({ width, height: 900 });
        await section.scrollIntoViewIfNeeded();
        expect(await section.evaluate(el => el.clientWidth > 0 && el.scrollWidth <= el.clientWidth)).toBe(true);
        await page.screenshot({ path: testInfo.outputPath('app-control-' + width + '.png') });
      }
      await section.getByRole('button', { name: 'Отменить' }).click();
      await audit.getByText('NTLM из Outlook', { exact: true }).click();
      const ntlm = card.locator('.sli-outlook-ntlm');
      await expect(ntlm.getByText('Совпало только имя olk.exe', { exact: true })).toBeVisible();
      await expect(ntlm).toContainText('4021');
      await expect(ntlm.getByRole('button', { name: 'Включить журнал Windows' })).toHaveCount(0);
      await expect(card.locator('details')).toHaveCount(0);
      for (const width of [1440, 1024]) {
        await page.setViewportSize({ width, height: 900 });
        await ntlm.scrollIntoViewIfNeeded();
        expect(await ntlm.evaluate(el => el.clientWidth > 0 && el.scrollWidth <= el.clientWidth)).toBe(true);
        await page.screenshot({ path: testInfo.outputPath('outlook-ntlm-' + width + '.png') });
      }
      await audit.getByText('SMB-клиент', { exact: true }).click();
      const smb = card.locator('.sli-smb-client');
      await expect(smb.getByText(/^31017 · Клиент SMB отклонил/)).toBeVisible();
      await expect(smb).toContainText('Версия события 31017 по данным Windows · 0');
      await expect(smb.getByRole('button', { name: 'Включить журнал Windows' })).toHaveCount(0);
      await expect(card.locator('details')).toHaveCount(0);
      for (const width of [1440, 1024]) {
        await page.setViewportSize({ width, height: 900 });
        await smb.scrollIntoViewIfNeeded();
        expect(await smb.evaluate(el => el.clientWidth > 0 && el.scrollWidth <= el.clientWidth)).toBe(true);
        await page.screenshot({ path: testInfo.outputPath('smb-client-' + width + '.png') });
      }
      await page.setViewportSize({ width: 1920, height: 1080 });
    }
    await card.getByRole('tab', { name: 'История' }).click();
    await expect(card.getByText(/Агент применил настройки.*×5/)).toBeVisible();
    await expect(card).not.toContainText('agent:');
    if (fixtureRole === 'dc') await page.screenshot({ path: '.beta1_screens/after-card-history.png' });
    await page.keyboard.press('Escape');
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.getByRole('button', { name: 'Отключённые 1', exact: true }).click();
  await expect(table.getByText('dc20.example.test')).toBeVisible();
  await expect(table.getByRole('columnheader')).toHaveText([
    'Компьютер', 'Версия', 'Роль', 'Состояние', 'Последняя связь', 'Последние данные', 'Аудит Windows',
  ]);
  await table.getByText('dc20.example.test').click();
  await expect(page).toHaveURL(new RegExp(items[19].id + '\\?filter=disabled$'));
  await page.goBack();
  await expect(table.getByText('dc20.example.test')).toBeVisible();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await page.getByRole('button', { name: 'Все 19', exact: true }).click();
  await expect(table.getByText('dc20.example.test')).toHaveCount(0);
  await page.getByRole('button', { name: 'Добавить агента', exact: true }).click();
  const panel = page.getByRole('dialog', { name: 'Добавить агента', exact: true });
  const address = panel.getByRole('textbox', { name: 'Адрес сервера для агентов' });
  const download = panel.getByRole('button', { name: 'Скачать агент для Windows', exact: true });
  await expect(panel.getByText(serverUrl, { exact: true })).toBeVisible();
  await expect(panel.getByText('aaaaaaaaaaaa…aaaaaaaaaaaa', { exact: true })).toBeVisible();
  await expect(address).toHaveCount(0);
  await page.screenshot({ path: '.beta1_screens/after-add.png' });
  await panel.getByRole('button', { name: 'Изменить', exact: true }).click();
  await expect(address).toHaveValue(serverUrl);
  await expect(download).toBeEnabled();
  const [installer] = await Promise.all([page.waitForEvent('download'), download.click()]);
  expect(installer.suggestedFilename()).toBe(fileName);
  await expect(panel.getByText('Ждём первый компьютер…')).toBeVisible();
  await page.screenshot({ path: '.beta1_screens/after-add-waiting.png' });
  const registered = new Date().toISOString();
  items.unshift({ ...items[0], id: '00000000-0000-4000-8000-000000000021', host_id: '00000000-0000-4000-8001-000000000021',
    host_name: 'new.example.test', created_at: registered, last_seen: registered, checked_at_utc: registered });
  const connected = panel.getByRole('link', { name: 'new.example.test подключился' });
  await expect(connected).toHaveAttribute('href', '/app/agents/' + items[0].id, { timeout: 8_000 });
  await page.screenshot({ path: '.beta1_screens/after-add-connected.png' });
  await panel.getByRole('button', { name: 'Закрыть', exact: true }).click();
  await page.getByRole('button', { name: 'Регистрация', exact: true }).click();
  const registration = page.getByRole('dialog', { name: 'Регистрация', exact: true });
  await expect(registration.getByText('3 компьютера', { exact: true })).toBeVisible();
  await page.screenshot({ path: '.beta1_screens/after-registration-keys.png' });
  await registration.getByRole('tab', { name: 'Ограничения', exact: true }).click();
  const limit = registration.getByRole('spinbutton', { name: 'Максимум компьютеров' });
  await expect(limit).toHaveValue('');
  await limit.fill('25');
  await registration.getByRole('button', { name: 'Сохранить', exact: true }).click();
  await expect(registration.getByRole('status')).toContainText(/Сохранено в/);
  await page.screenshot({ path: '.beta1_screens/after-registration-limits.png' });
  await registration.getByRole('tab', { name: 'Ручная регистрация', exact: true }).click();
  await expect(registration.getByRole('tabpanel')).toBeVisible();
  await page.screenshot({ path: '.beta1_screens/after-registration-manual.png' });
  expect(unexpected).toEqual([]);
});
