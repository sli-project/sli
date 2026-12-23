import { expect, test, type Locator } from '@playwright/test';
import { privilegeCohort, setupHome } from './home-fixture';

test.use({ timezoneId: 'Asia/Bangkok', channel: process.env.SLI_BROWSER_CHANNEL,
  launchOptions: { executablePath: process.env.SLI_TEST_CHROMIUM_EXECUTABLE_PATH } });

for (const width of [1000, 1366]) {
  test('Home confirms the sidebar counts and their destinations at ' + width + 'px', async ({ page }, testInfo) => {
    await page.setViewportSize({ width, height: 1100 });
    await setupHome(page, undefined, true);
    const collapsed = width === 1000;
    await page.goto('/app/?period=24h&domain=7' + (collapsed ? '' : '&collapse=off'));
    await expect(page.locator('[data-home-list] tbody tr').first()).toBeVisible({ timeout: 30_000 });
    const nav = page.getByRole('navigation', { name: 'Разделы' });
    for (const [name, count, route, filters] of [
      ['Проблемы', '55', '/app/', { period: '24h', queue_view: 'current', ...(collapsed ? {} : { collapse: 'off' }) }],
      ['Изменения в домене', '1', '/app/report/security.events.chains', { period: '24h' }],
      ['Состояние AD', '6', '/app/report/ad.infrastructure', { qualification: 'failed' }],
    ] as const) {
      const link = nav.getByRole('link', { name, exact: true });
      await expect(link.locator('.sli-ds-nav-item__badge')).toHaveText(count);
      const href = new URL((await link.getAttribute('href'))!, page.url());
      expect(href.pathname).toBe(route);
      expect(Object.fromEntries(href.searchParams)).toEqual({ domain: '7', ...filters });
      expect(await link.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
    }
    await expect(page.getByText('5 из 17 в подборке')).toBeVisible();
    await expect(page.getByText(/Показано 1–50 из 55/)).toBeVisible();
    if (!collapsed) await expect(page.locator('[data-problems-trend] .sli-ds-analytics-widget__count')).toHaveText('52');
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(width);
    await page.evaluate(() => document.fonts.ready);
    await page.screenshot({ path: testInfo.outputPath('sidebar-' + width + '.png'), animations: 'disabled', fullPage: true });
  });
}

async function checkLayout(header: Locator, first: Locator, rowTop: number, headerHeight: number) {
  expect(Math.abs((await first.boundingBox())!.y - rowTop)).toBeLessThanOrEqual(4);
  expect(Math.abs((await header.boundingBox())!.height - headerHeight)).toBeLessThanOrEqual(2);
}

for (const [width, rowTop, headerHeight] of [
  [1000, 316, 74], [1280, 516, 74], [1366, 465, 74], [1440, 465, 74], [1600, 425, 34],
]) {
  test('Home at ' + width + 'px', async ({ page }, testInfo) => {
    await page.setViewportSize({ width, height: 900 });
    await setupHome(page);
    await page.goto('/app/?period=24h');
    const grid = page.locator('[data-problems-trend]');
    const list = page.locator('[data-home-list]');
    const first = list.locator('tbody tr').first();
    await expect(first).toBeVisible({ timeout: 30000 });
    await expect(page.locator('[data-problems-context] table')).toHaveCount(2);
    await page.evaluate(() => document.fonts.ready);
    const narrow = width === 1000;
    const header = page.locator('.sli-ds-header__row').filter({ has: page.locator('.sli-ds-segmented') });
    for (const control of await header.locator('h1, button, a').all()) {
      await expect(control).toBeInViewport({ ratio: 0.99 });
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(width);
    await checkLayout(header, first, rowTop, headerHeight);
    await page.screenshot({ path: testInfo.outputPath('home-width-' + width + '.png'), animations: 'disabled' });
    if (narrow) await page.locator('[data-home-counters] [aria-expanded=false]').click();
    await expect(grid.locator('.sli-ds-chart__canvas svg')).toBeVisible();
    await expect(grid.locator(':scope > .sli-ds-analytics-widget')).toHaveCount(3);
    const wrapped = await page.locator('.sli-ds-segmented button, .sli-ds-mini-tabs button, [data-density-switch] button')
      .evaluateAll(buttons => buttons.filter(button => {
        const range = document.createRange();
        range.selectNodeContents(button);
        return range.getClientRects().length !== 1 || button.scrollWidth > button.clientWidth;
      }).map(button => button.textContent));
    expect(wrapped).toEqual([]);
    const legend = grid.locator('.sli-ds-chart-legend > [aria-hidden="false"]');
    await expect(legend.locator('.sli-ds-legend-item')).toHaveCount(5);
    expect(await legend.evaluate(node => {
      const clip = node.getBoundingClientRect();
      return [...node.children].every(child => {
        const item = child.getBoundingClientRect();
        return item.right <= clip.right + 0.5 && item.bottom <= clip.bottom + 0.5;
      });
    })).toBe(true);
    const hourLabels = await grid.locator('.sli-ds-chart__canvas svg text').evaluateAll(nodes => nodes
      .filter(node => /^\d\d:\d\d$/.test(node.textContent ?? '') && getComputedStyle(node).visibility === 'visible')
      .map(node => node.getBoundingClientRect().toJSON()).sort((a, b) => a.left - b.left));
    expect(hourLabels.length).toBeGreaterThan(1);
    for (const [index, label] of hourLabels.entries()) {
      if (index > 0) expect(label.left).toBeGreaterThanOrEqual(hourLabels[index - 1].right - 0.5);
    }

    const columns = list.getByRole('columnheader');
    const core = ['', /^Важность/, /^Последнее/, 'Объект', 'Проблема и главный факт'];
    await expect(columns).toHaveText(narrow ? [...core, /^Попытки/] :
      [...core, 'Категория', /Инициатор/, /^Попытки/, 'Состояние']);
    expect(await list.locator('.sli-ds-table__scroll').evaluate(node => node.scrollWidth - node.clientWidth)).toBeLessThanOrEqual(1);
    await columns.last().scrollIntoViewIfNeeded();
    await expect(columns.last()).toBeInViewport({ ratio: 0.99 });
  });
}

test('Home shows the observed facts and opens only the named repeats', async ({ page }) => {
  await page.setViewportSize({ width: 1366, height: 900 });
  await setupHome(page, { total: 0, href: '/app/report/security.events.chains?domain=7', items: [] });
  await page.goto('/app/?period=24h');
  const queue = page.locator('[data-home-list]');
  const groupRow = queue.getByRole('row', { name: /Добавление учётной записи в Domain Admins/ });
  await expect(groupRow).toContainText('Участник: i.petrova', { timeout: 30000 });
  await expect(queue.getByRole('row', { name: /Агент SLI остановлен или отключён/ })).toContainText('11:25:00');
  await expect(queue.getByRole('row', { name: /192\.0\.2\.88/ })).toContainText('Адресов: 1');
  const changes = page.getByRole('table', { name: 'Изменения прав и настроек' });
  await expect(changes.getByRole('columnheader')).toHaveCount(3);
  await expect(changes).toContainText('За выбранный период изменений нет');

  const readGroup = page.waitForRequest(request => new URL(request.url()).searchParams.has('cohort')
    && new URL(request.url()).pathname.endsWith('/security.problems/data'));
  await groupRow.getByRole('link', { name: /Открыть Добавление учётной записи в Domain Admins \(×2\)/ }).click();
  await expect(page).toHaveURL(/\/app\/report\/security\.problems\?/);
  const params = new URL((await readGroup).url()).searchParams;
  expect(params.get('cohort')).toBe(JSON.stringify(privilegeCohort));
  expect(params.get('fold')).toBe('false');
  expect(params.get('queue_view')).toBe('open');
  expect(params.get('domain')).toBe('7');
  const table = page.locator('[data-problems-queue-table]');
  await expect(page.getByRole('button', { name: /Добавление учётной записи в Domain Admins ×/ })).toBeVisible();
  await expect(table.locator('tbody tr')).toHaveCount(2);
  await expect(table.getByRole('cell', { name: /i\.petrova/ })).toBeVisible();
  await expect(table.getByRole('cell', { name: /it\.support/ })).toBeVisible();
});

for (const locale of ['en', 'ru'] as const) {
  for (const via of ['header', 'menu']) {
    test('AD failures open from the ' + via + ' in ' + locale, async ({ page }, testInfo) => {
      const sections: (string | null)[] = [];
      page.on('request', request => {
        const url = new URL(request.url());
        if (url.pathname === '/api/v1/home/summary') sections.push(url.searchParams.get('section'));
      });
      await page.setViewportSize({ width: 1440, height: 900 });
      await setupHome(page, undefined, true, false, locale);
      await page.goto('/app/?domain=7&period=24h');
      const header = page.locator('.sli-ds-since-login a').last();
      const menu = page.locator('nav a[href*="ad.infrastructure"]');
      await expect(header).toHaveText(locale === 'en' ? '6 of 24 failed' : 'не пройдено 6 из 24', { timeout: 30000 });
      await expect(menu.locator('.sli-ds-nav-item__badge')).toHaveText('6');
      expect(sections.filter(section => ['score', 'score-history', 'weekly-review', 'weekly-print'].includes(section ?? ''))).toEqual([]);
      await page.evaluate(() => document.fonts.ready);
      const first = page.locator('[data-home-list] tbody tr').first();
      await expect(first).toBeVisible();
      const row = page.locator('.sli-ds-header__row').filter({ has: page.locator('.sli-ds-segmented') });
      await checkLayout(row, first, locale === 'en' ? 458 : 465, 74);
      if (via === 'header') {
        await page.screenshot({ path: testInfo.outputPath('home-ad-' + locale + '.png'), animations: 'disabled' });
      }
      await (via === 'header' ? header : menu).click();
      await expect(page.locator('.sli-ds-chip[aria-pressed=true] strong').first()).toHaveText('6');
      const destination = new URL(page.url());
      expect(destination.pathname).toBe('/app/report/ad.infrastructure');
      expect(Object.fromEntries(destination.searchParams)).toEqual({ domain: '7', qualification: 'failed', view: 'overview' });
      await expect(page.locator('.sli-ds-chip strong').first()).toHaveText('24');
      await expect(page.locator('main tbody tr')).toHaveCount(6);
    });
  }
}
