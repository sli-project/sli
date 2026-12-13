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
    await expect(page.locator('[data-problems-trend]')).toContainText('55');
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
    const twoColumns = width <= 1280;
    const wrappedHeader = width < 1600;
    const top = wrappedHeader ? 146 : 106;
    const tableY = (twoColumns ? 674 : 449) + (wrappedHeader ? 40 : 0);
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
    await checkBox(widgets.nth(0), twoColumns ? [240, top, 260, 213] : [240, top, 286, 241]);
    await checkBox(widgets.nth(1), twoColumns ? [512, top, width - 528, 213] : [538, top, width - 956, 241]);
    await checkBox(widgets.nth(2), twoColumns ? [240, top + 225, width - 256, 241] : [width - 406, top, 390, 241]);
    const modes = grid.locator('[data-trend-heading] button');
    await checkBox(modes.nth(0), [twoColumns ? 749 : 775, top + 8, 87, 24]);
    await checkBox(modes.nth(1), [twoColumns ? 838 : 864, top + 8, 60, 24]);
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

    await expect(page.locator('[data-queue-search]')).toHaveCSS('width', narrow ? '180px' : '240px');
    await checkBox(page.locator('[data-queue-tools] .sli-ds-filter-chips'), [253, tableY - 81, 518, 32]);
    await checkBox(list.locator('thead'), [241, tableY, 1342, 35]);
    await checkBox(list.locator('tbody tr').first(), [241, tableY + 35, 1342, 54]);
    await checkBox(list.locator('.sli-ds-table__footer'), [241, tableY + 430, width - 258, 39]);
    const columns = list.getByRole('columnheader');
    await expect(columns).toHaveText(['', /^Важность/, /^Последнее/, 'Объект', 'Проблема и главный факт',
      'Категория', 'Источники', /^Попытки/, 'Состояние']);
    expect(await columns.evaluateAll(nodes => nodes.map(n => Math.round(n.getBoundingClientRect().width))))
      .toEqual([34, 124, 124, 190, 334, 162, 176, 94, 104]);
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
