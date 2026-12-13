import { expect, test } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createTableViewFixture } from '../table-view-fixture';

test.use({ viewport: { width: 1600, height: 1000 },
  launchOptions: { executablePath: process.env.SLI_TEST_CHROMIUM_EXECUTABLE_PATH } });

test('active attack overview and shell', async ({ page }) => {
  const read = (path: string) => JSON.parse(readFileSync(new URL('../../../' + path, import.meta.url), 'utf8'));
  const navigation = read('config/navigation_v3.json');
  const definition = read('server-dotnet/src/Sli.Server/Reporting/V2/report-definitions.json')
    .find((report: { key: string }) => report.key === 'security.problems');
  definition.default_domain_id = 1;
  definition.default_domain_state = 'available';
  definition.filter_options = { domain: [{ value: '1', label: 'example.test' }] };
  const tableView = createTableViewFixture();
  const now = '2026-12-13T01:52:00Z';
  await page.clock.setFixedTime(new Date(now));
  await page.addInitScript(() => {
    localStorage.setItem('sli.locale', 'ru');
    localStorage.setItem('sli.theme', 'dark');
  });
  const objects = [
    { name: 'Administrator', count: 2, severity: 'critical', events: 221381 },
    { name: 'LAB-DC02', count: 2, severity: 'critical', events: 2 },
    { name: 'i.petrova', count: 1, severity: 'critical', events: 2 },
    { name: 'LAB-DC01', count: 3, severity: 'high', events: 96 },
  ];
  const timestamp = (value: string) => new Date('2026-12-' + value.slice(0,2) + 'T' + value.slice(-5) + ':00+07:00').toISOString();
  const active = [
    [10482,'critical', 'brute', 'Успешный вход после подбора пароля', 'Administrator', '198.51.100.24',39041,'new', '13.12, 04:12', '13.12, 08:48',[19,20,21,22,23],19],
    [10479,'critical', 'privilege', 'Добавление учётной записи в Domain Admins', 'i.petrova', 'LAB-DC01',2,'new', '13.12, 07:31', '13.12, 07:31',[22],22],
    [10474,'critical', 'dc_ops', 'Очищен журнал безопасности Security', 'LAB-DC02', 'LAB-DC02',1,'active', '13.12, 02:19', '13.12, 02:19',[17],17],
    [10480,'high', 'brute', 'Подбор пароля к одной учётной записи', 'Administrator', '198.51.100.77',182340,'new', '11.12, 21:05', '13.12, 08:50',[2,3,14,15,16,17,18,19,20,21,22,23],null],
    [10481,'high', 'spray', 'Перебор учётных записей с внешнего адреса', 'example.test', '203.0.113.19',4812,'new', '12.12, 18:11', '13.12, 08:44',[9,10,18,19,20,21,22,23],9],
    [10478,'high', 'kerberos', 'Массовый запрос билетов служб (Kerberoasting)', 'd.morozov', '192.0.2.61',27,'new', '13.12, 06:41', '13.12, 06:45',[21],21],
    [10477,'high', 'dc_ops', 'Создана задача планировщика на контроллере домена', 'LAB-DC01', 'LAB-DC01',1,'new', '13.12, 05:54', '13.12, 05:54',[20],20],
    [10476,'high', 'brute', 'Подбор пароля к сервисной учётной записи', 'svc-sql', '198.51.100.112',8934,'new', '12.12, 23:10', '13.12, 05:10',[14,15,16,17,18,19,20],14],
    [10475,'high', 'privilege', 'Изменены права доступа (ACL) групповой политики', 'Default Domain Policy', 'LAB-DC01',1,'active', '13.12, 04:22', '13.12, 04:22',[19],19],
    [10472,'high', 'dc_ops', 'Изменена политика аудита на контроллере', 'LAB-DC02', 'LAB-DC02',1,'active', '13.12, 02:14', '13.12, 02:14',[17],17],
    [10470,'high', 'brute', 'Подбор пароля к резервной учётной записи', 'svc-backup', '203.0.113.44',412,'new', '12.12, 22:15', '13.12, 01:08',[13,14,15,16],13],
    [10468,'high', 'spray', 'Перебор учётных записей с внутреннего хоста', 'LAB-DC01', '192.0.2.88',94,'new', '12.12, 16:20', '12.12, 19:40',[7,8,9,10],7],
    [10466,'high', 'privilege', 'Попытки входа под отключённой учётной записью', 'm.sokolova', '192.0.2.105',37,'new', '12.12, 16:05', '12.12, 16:40',[7],7],
    [10465,'high', 'privilege', 'Сброшен пароль привилегированной учётной записи', 'svc-backup', 'LAB-DC01',1,'new', '12.12, 13:18', '12.12, 13:18',[4],4],
    [10462,'medium', 'privilege', 'Добавление в группу Server Operators', 'it.support', 'LAB-DC01',1,'new', '12.12, 15:42', '12.12, 15:42',[6],6],
    [10460,'medium', 'dc_ops', 'Установлена новая служба на контроллере домена', 'LAB-DC01', 'LAB-DC01',1,'new', '12.12, 11:25', '12.12, 11:25',[2],2],
    [10458,'low', 'privilege', 'Включён бессрочный пароль для учётной записи', 'svc-scan', 'LAB-DC01',1,'new', '12.12, 10:09', '12.12, 10:09',[1],1],
  ] as const;
  const rows = active.map(([id, severity, , title_text, entity_text, actor_text, evidence_total, status, first, last]) => ({
    id, severity, title_text, entity_text, actor_text, evidence_total, status, occurrence_count: 1,
    first_seen_utc: timestamp(first), last_seen_utc: timestamp(last),
  }));
  const history = [
    ...active.map(([,severity,kind,,,,,,,,hours,added]) => ({ severity, kind, hours, added })),
    { severity: 'medium', kind: 'brute', hours: [5], added: 5 },
    { severity: 'high', kind: 'brute', hours: [0,1,2], added: 0 },
    { severity: 'medium', kind: 'privilege', hours: [0], added: 0 },
    { severity: 'high', kind: 'spray', hours: [0], added: null },
    { severity: 'low', kind: 'dc_ops', hours: [3], added: 3 },
  ];
  const kinds = Object.entries({ brute: 'Подбор пароля', spray: 'Перебор учёток', privilege: 'Привилегии и AD',
    kerberos: 'Kerberoasting', dc_ops: 'Службы и аудит DC' }).map(([key, label]) => ({ key, label }));
  const items = Array.from({ length: 24 }, (_, i) => {
    const bucket = history.filter(row => row.hours.some(hour => hour === i));
    const counts = (keys: readonly string[], field: 'severity' | 'kind', fresh = false) =>
      Object.fromEntries(keys.map(key => [key, bucket.filter(row => row[field] === key && (!fresh || row.added === i)).length]));
    const severities = ['critical','high','medium','low'];
    const categories = kinds.map(item => item.key);
    return { at: new Date(Date.UTC(2026,11,12,2+i)).toISOString(), ...counts(severities,'severity'),
      kinds: counts(categories,'kind'), new_by_kind: counts(categories,'kind',true), new_by_severity: counts(severities,'severity',true) };
  });
  const capabilities = ['access.manage','operations.view','problem.view','investigations.manage'];
  const agents = ['LAB-DC01','LAB-DC02'].map((name,i) => ({
    name: name+'.example.test', id: String(i+1), host_id: name, domains: ['example.test'], agent_version: '26.0.484',
    last_seen: i ? '2026-12-13T01:51:52Z' : '2026-12-13T01:51:44Z', last_packet_at: i ? '2026-12-13T01:51:52Z' : '2026-12-13T01:51:44Z',
    state: 'current', connection: 'online', modules: [{ module_id: 'sli.windows.ad-dc', channels: [] }],
  }));
  const principal = { username: 'admin', type: 'session', id: 1 };
  const responses: Record<string, unknown> = {
    '/api/v1/ui/bootstrap': { principal, capabilities, server_time_zone: 'Asia/Bangkok' },
    '/api/v1/access/effective': { subject: principal, platform_owner: true, capabilities,
      reports: Object.keys(navigation.core_reports).concat(['ad.users.v2','ad.computers.v6','ad.gpo.v2','ad.infrastructure','ad.state'])
        .map(report_key => ({ report_key, allowed: true })) },
    '/api/v2/reports': { contract_id: 'sli.report-catalog.v2', navigation, items: [] },
    '/api/diagnostics/overview': { status: 'ok' },
    '/api/v1/setup/status': { agent_collection: { state: 'current', items: agents, has_domain_controller_agent: true } },
    '/api/v1/domains': { items: [{ id: 1, display_name: 'example.test' }] },
    '/api/v2/reports/security.problems': definition,
    '/api/v1/home/summary': { updated_at: now, since_previous_login: { new_count: 6, closed_count: 4,
      new_href: '/app/?queue_view=all', closed_href: '/app/?queue_view=resolved' },
      weak_spots: { items: [], failed: [], total: 5 }, changes: { items: [], total: 11 } },
  };
  await page.route(url => url.pathname.startsWith('/api/'), route => {
    const req = route.request();
    const { pathname, searchParams } = new URL(req.url());
    const view = tableView(pathname, req.method(), () => req.postDataJSON());
    if (view) return route.fulfill({ json: view });
    if (pathname === '/api/v1/home/summary' && searchParams.get('section') === 'trend')
      return route.fulfill({ json: { bucket: 'hour', items, from: items[0].at, to: now, top_objects: objects,
        kinds, open_by_severity: { critical: 3, high: 11, medium: 2, low: 1 } } });
    if (pathname === '/api/v2/reports/security.problems/data') {
      const filtered = rows.filter(row => !searchParams.has('severity') || row.severity === searchParams.get('severity'));
      return route.fulfill({ json: { report_key: definition.key, state: 'ok', items: filtered,
        filtered_count: filtered.length, has_more: false, metrics: [], collections: {}, filter_options: definition.filter_options,
        series: { queue_counts: { open: 14, active: 3, deferred: 1, resolved: 4, all: 22 } } } });
    }
    return route.fulfill({ json: responses[pathname] ?? { items: [] } });
  });
  await page.goto('/app/?domain=1&period=24h');
  const grid = page.locator('[data-problems-trend]');
  await expect(grid.locator('.sli-ds-chart__canvas svg')).toBeVisible({ timeout: 30000 });
  await expect(page.locator('main tbody tr').first()).toBeVisible();
  await page.evaluate(async () => { await document.fonts.ready; });
  await page.screenshot({ path: fileURLToPath(new URL('home-redesign-a.png', import.meta.url)) });
  const widgets = await grid.locator(':scope > .sli-ds-analytics-widget').evaluateAll(nodes => nodes.map(node => node.getBoundingClientRect().toJSON()));
  expect(widgets.map(box => box.height)).toEqual([241,241,241]);
  expect(widgets.map(box => box.width)).toEqual([286,644,390]);
  expect(widgets.map(box => box.x)).toEqual([240,538,1194]);
  expect(widgets.map(box => box.y)).toEqual([106,106,106]);
  expect((await page.getByRole('banner').boundingBox())!.height).toBe(48);
  expect((await page.locator('[data-sev]').first().boundingBox())!.height).toBe(29);
  expect(await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--sli-row-height').trim())).toBe('42px');
  expect((await page.locator('main tbody tr').first().boundingBox())!.height).toBeCloseTo(54, 0);
  await expect(page.locator('.sli-ds-shell__sidebar')).toHaveCSS('width','224px');
  expect(await page.locator('.sli-ds-shell__nav a').evaluateAll(items => items.every(item => item.getBoundingClientRect().height === 35))).toBe(true);
  await page.keyboard.press('Control+k');
  await expect(page.locator('#global-search')).toBeFocused();
  await page.locator('.sli-ds-agent-pill').click();
  await expect(page.locator('.sli-ds-agent-popover')).toContainText(agents[0].name);
  await page.keyboard.press('Escape');
  await page.locator('.sli-ds-topbar-cluster > button').click();
  await expect(page.locator('html')).toHaveAttribute('data-theme','light');
  await page.locator('.sli-ds-topbar-cluster > button').click();
  const objectQuery = page.waitForRequest(request => new URL(request.url()).searchParams.get('q') === 'Administrator');
  await grid.locator('.sli-ds-top-row').first().click();
  await objectQuery;
  await grid.locator('.sli-ds-top-row').first().click();
  await grid.locator('[data-sev="critical"]').click();
  await expect(page.locator('main tbody tr')).toHaveCount(3);
  await grid.locator('.sli-ds-analytics-widget').last().getByRole('button').nth(1).click();
  await expect(grid.getByRole('table')).toContainText(agents[0].name);
  await page.locator('.sli-ds-header-right button').last().click();
  await page.reload();
  await expect(page.locator('.sli-ds-header-right button').last()).toHaveAttribute('aria-expanded','false');
  await expect(grid).toHaveCount(0);
  await page.locator('.sli-ds-brand-slot button').click();
  await expect(page.locator('.sli-ds-shell__sidebar')).toHaveCSS('width','56px');
  await page.setViewportSize({width:1366,height:768});
  await page.locator('[data-expand]').click();
  await page.locator('.sli-ds-header-right button').last().click();
  await expect(grid).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(1366);
  expect(await page.locator('.sli-ds-analytics-widget__head, .sli-ds-shell__nav a').evaluateAll(elements =>
    elements.filter(el => el.scrollWidth > el.clientWidth + 1).map(el => el.textContent))).toEqual([]);
});
