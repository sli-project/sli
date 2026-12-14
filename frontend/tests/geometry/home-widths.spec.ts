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
      ['Состояние AD', '4', '/app/report/ad.infrastructure', {}],
    ] as const) {
      const link = nav.getByRole('link', { name, exact: true });
      await expect(link.locator('.sli-ds-nav-item__badge')).toHaveText(count);
      const href = new URL((await link.getAttribute('href'))!, page.url());
      expect(href.pathname).toBe(route);
      expect(Object.fromEntries(href.searchParams)).toEqual({ domain: '7', ...filters });
      expect(await link.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
    }
    await expect(page.getByText('5 из 17 в подборке')).toBeVisible();
    await expect(page.getByText('Примеры из доступных отчётов об изменениях в домене, паролях и групповых политиках.')).toBeVisible();
    await expect(page.getByText(/Показано 1–50 из 55/)).toBeVisible();
    await expect(page.locator('[data-problems-trend] .sli-ds-analytics-widget__count')).toHaveText('52');
    await expect(page.getByText('Примеры из доступных отчётов об AD, пользователях, компьютерах и групповых политиках.')).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(width);
    await page.evaluate(() => document.fonts.ready);
    await page.screenshot({ path: testInfo.outputPath('sidebar-' + width + '.png'), animations: 'disabled', fullPage: true });
  });
}

async function checkBox(locator: Locator, expected: number[]) {
  const box = await locator.boundingBox();
  expect(box, String(locator)).not.toBeNull();
  const actual = [box!.x, box!.y, box!.width, box!.height];
  expected.forEach((value, i) => {
    expect(Math.abs(actual[i] - value), locator + ' box ' + actual).toBeLessThanOrEqual(4);
  });
}

// The current dashboard includes the domain assessment and weekly review above the queue.
const layout: Record<number, { widgets: number[][]; modes: number[][]; table: number[]; columns: number[];
  filters: number[]; searchWidth: number }> = {
  1000: {
    widgets: [[240, 146, 193, 235], [441, 146, 296, 233], [746, 146, 238, 220]],
    modes: [[452, 178, 81, 24], [535, 178, 54, 24]],
    table: [241, 527, 742, 35], columns: [26, 94, 80, 76, 168, 67, 96, 65, 70],
    filters: [253, 446, 471, 32], searchWidth: 214,
  },
  1280: {
    widgets: [[240, 146, 215, 214], [467, 146, 519, 197], [998, 146, 266, 222]],
    modes: [[704, 156, 89, 24], [795, 156, 62, 24]],
    table: [241, 556, 1022, 35], columns: [32, 96, 104, 123, 301, 102, 107, 75, 82],
    filters: [253, 475, 471, 32], searchWidth: 240,
  },
  1366: {
    widgets: [[240, 146, 233, 214], [485, 146, 564, 197], [1061, 146, 289, 222]],
    modes: [[722, 156, 89, 24], [813, 156, 62, 24]],
    table: [241, 516, 1108, 35], columns: [32, 100, 104, 133, 355, 111, 116, 75, 82],
    filters: [253, 475, 471, 32], searchWidth: 160,
  },
  1600: {
    widgets: [[240, 106, 282, 214], [534, 106, 688, 197], [1235, 106, 349, 222]],
    modes: [[771, 116, 89, 24], [862, 116, 62, 24]],
    table: [241, 476, 1342, 35], columns: [32, 121, 121, 161, 443, 134, 141, 90, 99],
    filters: [253, 435, 519, 32], searchWidth: 231,
  },
};

for (const width of [1000, 1280, 1366, 1600]) {
  test('Home at ' + width + 'px', async ({ page }, testInfo) => {
    await page.setViewportSize({ width, height: 900 });
    await setupHome(page);
    await page.goto('/app/?period=24h');
    const grid = page.locator('[data-problems-trend]');
    const list = page.locator('[data-home-list]');
    await expect(grid.locator('.sli-ds-chart__canvas svg')).toBeVisible({ timeout: 30000 });
    await expect(list.locator('tbody tr').first()).toBeVisible();
    await expect(page.locator('[data-problems-context] table')).toHaveCount(2);
    await page.evaluate(() => document.fonts.ready);
    await page.screenshot({ path: testInfo.outputPath('home-width-' + width + '.png'),
      animations: 'disabled' });

    const narrow = width === 1000;
    const wrappedHeader = width < 1600;
    const expected = layout[width];
    const [tableX, tableY, tableWidth] = expected.table;
    const header = page.locator('.sli-ds-header__row').filter({ has: page.locator('.sli-ds-segmented') });
    await checkBox(header.locator('h1'), [240, 63, 104, 28]);
    await checkBox(header.locator('.sli-ds-select__trigger'), [365, 61, 132, 32]);
    await checkBox(header.locator('.sli-ds-segmented'), [507, 61, 188, 32]);
    await checkBox(header.locator('.sli-ds-since-login'), narrow ? [240, 107, 263, 22] : [838, 66, 263, 22]);
    await checkBox(header.locator('.sli-ds-header-right button').first(),
      [width - 272, wrappedHeader ? 102 : 61, 102, 32]);
    await checkBox(header, [240, 60, width - 256, wrappedHeader ? 74 : 34]);
    for (const button of await header.locator('.sli-ds-header-right button').all()) {
      await expect(button).toBeInViewport({ ratio: 0.99 });
    }
    expect(await header.evaluate(node => node.scrollWidth)).toBe(width - 256);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(width);

    const widgets = grid.locator(':scope > .sli-ds-analytics-widget');
    for (const [index, box] of expected.widgets.entries()) await checkBox(widgets.nth(index), box);
    const modes = grid.locator('[data-trend-heading] button');
    for (const [index, box] of expected.modes.entries()) await checkBox(modes.nth(index), box);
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

    expect(Math.round((await page.locator('[data-queue-search]').boundingBox())!.width)).toBe(expected.searchWidth);
    await checkBox(page.locator('[data-queue-tools] .sli-ds-filter-chips'), expected.filters);
    await checkBox(list.locator('thead'), expected.table);
    if (width === 1366) {
      const top = (await list.locator('thead').boundingBox())!.y;
      console.log(JSON.stringify({ width, top }));
      expect(top).toBeCloseTo(516, 0);
    }
    await checkBox(list.locator('tbody tr').first(), [tableX, tableY + 35, tableWidth, narrow ? 59 : 54]);
    await checkBox(list.locator('.sli-ds-table__footer'), [241, tableY + 430, width - 258, 39]);
    const columns = list.getByRole('columnheader');
    await expect(columns).toHaveText(['', /^Важность/, /^Последнее/, 'Объект', 'Проблема и главный факт',
      'Категория', 'Источники', /^Попытки/, 'Состояние']);
    expect(await columns.evaluateAll(nodes => nodes.map(n => Math.round(n.getBoundingClientRect().width))))
      .toEqual(expected.columns);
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
