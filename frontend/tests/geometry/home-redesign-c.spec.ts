import { expect, test } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createTableViewFixture } from '../table-view-fixture';

test.use({ viewport: { width: 1600, height: 1000 }, timezoneId: 'Asia/Bangkok',
  launchOptions: { executablePath: process.env.SLI_TEST_CHROMIUM_EXECUTABLE_PATH } });

test('active attack quick view keeps the queue position and targets the selected problem', async ({ page }) => {
  const navigation = JSON.parse(readFileSync(new URL('../../../config/navigation_v3.json', import.meta.url), 'utf8'));
  const tableView = createTableViewFixture();
  const key = 'security.problems';
  const capabilities = ['operations.view', 'problem.view', 'investigations.manage'];
  const observed = '2026-12-13T08:52:00+07:00';
  const attack = {
    id: 10482, severity: 'critical', status: 'new', rule_code: 'semantic.qw.password-brute-force',
    title_text: 'Успешный вход после подбора пароля', first_seen_utc: '2026-12-13T04:12:00+07:00', last_seen_utc: '2026-12-13T08:48:11+07:00',
    queue_attack: { successful_sign_in: true, successful_sign_in_count: 1, accounts: ['Administrator'],
      addresses: ['198.51.100.24'], address_count: 41, event_count: 39041 },
    next_text: 'Заблокируйте 198.51.100.24 и ещё 40 адресов на межсетевом экране; завершите активные сессии и смените пароль Administrator.',
  };
  const items = [attack, ...[
    ['Добавление учётной записи в Domain Admins', 'i.petrova'], ['Очищен журнал безопасности Security', 'LAB-DC02'],
    ['Перебор учётных записей с внешнего адреса', 'example.test'], ['Подбор пароля к одной учётной записи', 'Administrator'],
    ['Массовый запрос билетов служб (Kerberoasting)', 'd.morozov'], ['Создана задача планировщика на контроллере домена', 'LAB-DC01'],
    ['Подбор пароля к сервисной учётной записи', 'svc-sql'], ['Изменены права доступа (ACL) групповой политики', 'Default Domain Policy'],
    ['Изменена политика аудита на контроллере', 'LAB-DC02'], ['Подбор пароля к резервной учётной записи', 'adm.reserve'],
  ].map(([title_text, entity_text], i) => ({ id: 10479 - i, title_text, entity_text, status: 'new', severity: i < 2 ? 'critical' : 'high' }))];
  const events = ['08:48:11', '08:47:59', '06:14:02'].map((time, i) => ({
    event_db_id: 100 - i, time_created_utc: '2026-12-13T' + time + '+07:00', event_id: i ? 4625 : 4624,
    hostname: 'LAB-DC01', source: i === 2 ? '203.0.113.88' : '198.51.100.24',
  }));
  const decisions: unknown[] = [];
  await page.clock.setFixedTime(new Date(observed));
  await page.addInitScript(() => { localStorage.setItem('sli.locale', 'ru'); localStorage.setItem('sli.theme', 'dark'); });
  await page.route(url => url.pathname.startsWith('/api/'), async route => {
    const { pathname, searchParams } = new URL(route.request().url());
    const result = { contract_id: 'sli.report-result.v2', report_key: key, state: 'ok', has_more: false, columns: [], filter_options: {} };
    const view = tableView(pathname, route.request().method(), () => route.request().postDataJSON());
    let json: unknown = view ?? { items: [] };
    if (pathname === '/api/v1/ui/bootstrap') json = { effective_role: 'admin', principal: { username: 'operator', role: 'admin' },
      server_time_zone: 'Asia/Bangkok', capabilities, navigation: [] };
    if (pathname === '/api/v1/access/effective') json = { subject: { type: 'user', id: 1, username: 'operator', coarse_role: 'admin' },
      capabilities, reports: [{ report_key: key, allowed: true }] };
    if (pathname === '/api/v2/reports') json = { contract_id: 'sli.report-catalog.v2', navigation, items: [] };
    if (pathname === '/api/v1/domains') json = { items: [{ id: 1, display_name: 'example.test' }] };
    if (pathname === '/api/v2/reports/security.problems') json = {
      key, title: 'Проблемы', default_domain_id: 1, access: { allowed: true }, detail: { query_available: true, columns: [] },
      filter_options: { domain: [{ value: '1', label: 'example.test' }] }, columns: [], views: [], presets: [], row_links: [],
      params: ['queue_view', 'q', 'page', 'activity_from', 'activity_to'].map(key => ({ key })),
    };
    if (pathname === '/api/v2/reports/security.problems/data') json = { ...result, filtered_count: items.length,
      items: items.filter(item => !searchParams.has('id') || item.id === Number(searchParams.get('id'))),
      series: { queue_counts: { open: items.length, all: items.length, deferred: 0, resolved: 0, active: 0 } } };
    if (pathname === '/api/v2/reports/security.problems/rows/10482/detail') json = { ...result, items: events };
    if (pathname === '/api/v1/home/summary') {
      const from = searchParams.get('from')!, to = searchParams.get('to')!;
      const counts = { critical: 3, high: 8, medium: 0, low: 0 };
      json = searchParams.get('section') === 'trend' ? { from, to, bucket: 'hour', kinds: [], open_by_severity: counts,
        items: Array.from({ length: 24 }, (_, i) => ({ at: new Date(Date.parse(from) + i * 3600000).toISOString(),
          high: 1 + i % 5, critical: i >= 19 ? 3 : i % 2, medium: 0, low: 0, kinds: {}, new_by_severity: { ...counts, critical: i === 19 ? 3 : 0, high: i % 3 === 0 ? 1 : 0 }, new_by_kind: {} })) }
        : { from, to, updated_at: observed, since_previous_login: null, changes: { href: '/app/report/security.events.chains',
            items: [{ at: observed, name: 'Domain Admins', event_id: 4728, initiator: 'adm.sidorov' }] },
          weak_spots: { href: '/app/report/ad.infrastructure', total: 1, failed: [],
            items: [{ id: 'ws-1', name: 'Default Domain Policy', label: 'Минимальная длина пароля', expected: '≥ 14 знаков', actual: '7 знаков', at: observed }] } };
    }
    if (pathname === '/api/findings/queue-decisions') {
      decisions.push(route.request().postDataJSON());
      attack.status = 'active';
      json = { updated: 1 };
    }
    await route.fulfill({ json });
  });
  await page.goto('/app/');
  const row = page.locator('[data-problem-link="10482"]');
  await row.click();
  const panel = page.getByRole('dialog', { name: attack.title_text });
  await expect(panel.getByText('08:48:11')).toBeVisible();
  await expect(panel.getByText('Успешный вход → LAB-DC01')).toBeVisible();
  await expect(panel.getByText('13.12, 08:48 (4 ч 36 м)')).toBeVisible();
  await expect(panel).toHaveCSS('background-color', 'rgb(18, 26, 40)');
  await expect(panel).toHaveCSS('width', '560px');
  await expect(panel.getByRole('link', { name: 'Все в Журнале →' })).toHaveAttribute('href',
    '/app/report/events.journal?finding=10482&domain=1&hide_open_problem_evidence=off&view=all');
  await expect(panel.getByRole('button', { name: 'Открыта' })).toHaveAttribute('aria-pressed', 'true');
  await page.mouse.move(0, 0);
  await page.screenshot({ path: fileURLToPath(new URL('./home-redesign-c.png', import.meta.url)), animations: 'disabled' });
  const blocks = await panel.locator('section').evaluateAll(nodes => nodes.map(node => [node.querySelector('h3')?.textContent, node.clientWidth]));
  expect(blocks).toEqual([['Что сделать', 523], ['Состояние разбора', 527], ['Паспорт фактов', 527], ['Основания (ключевые события)', 527]]);
  await expect(panel.locator('footer')).toHaveCSS('height', '53px');
  await expect(panel.locator('[data-review] button').first()).toHaveCSS('height', '32px');
  expect(Math.round((await panel.locator('tbody tr').first().boundingBox())!.height)).toBe(30);
  await panel.getByRole('button', { name: 'Отложить' }).click();
  await expect(page.locator('.sli-ds-modal')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.locator('.sli-ds-modal')).toBeHidden();
  await expect(panel).toBeVisible();
  await panel.getByRole('button', { name: 'Взять в работу' }).click();
  await page.getByRole('button', { name: 'Сохранить решение' }).click();
  await expect(panel.getByRole('button', { name: 'Взять в работу' })).toHaveAttribute('aria-pressed', 'true');
  expect(decisions).toEqual([{ ids: [10482], state: 'active' }]);
  await page.keyboard.press('Escape');
  await expect(panel).toBeHidden();
  await expect(row).toBeFocused();
  await page.setViewportSize({ width: 1600, height: 640 });
  await row.evaluate(node => node.scrollIntoView({ block: 'center' }));
  const before = await row.evaluate(node => node.getBoundingClientRect().top);
  expect(await page.evaluate(() => window.scrollY)).toBeGreaterThan(0);
  await row.click();
  await expect(panel).toBeVisible();
  await page.locator('.sli-problem-preview .sli-ds-drawer__scrim').click({ position: { x: 40, y: 60 } });
  await expect(panel).toBeHidden();
  expect(await row.evaluate(node => node.getBoundingClientRect().top)).toBe(before);
  await page.evaluate(() => document.documentElement.dataset.theme = 'light');
  await row.click();
  await expect(panel).toHaveCSS('background-color', 'rgb(255, 255, 255)');
  await panel.getByRole('link', { name: 'Полная страница проблемы →' }).click();
  await expect(page.locator('[data-problem-card]')).toBeVisible();
});
