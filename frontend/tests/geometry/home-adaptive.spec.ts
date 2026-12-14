import { expect, test, type Locator } from '@playwright/test';
import { longHomeObjects, setupHome, mockPartialAssessment } from './home-fixture';

test.use({ timezoneId: 'Asia/Bangkok', channel: process.env.SLI_BROWSER_CHANNEL,
  launchOptions: { executablePath: process.env.SLI_TEST_CHROMIUM_EXECUTABLE_PATH } });

const sizing = (columns: Locator) => columns.evaluateAll(nodes => nodes.map(node => Math.round(node.getBoundingClientRect().width)));

const fitsLine = (element: Locator) => element.evaluate(node => {
  const range = document.createRange();
  range.selectNodeContents(node);
  const lines = [...range.getClientRects()].filter(rect => rect.width > 0);
  const box = node.getBoundingClientRect();
  return lines.length === 1 && lines[0].left >= box.left - 0.5 && lines[0].right <= box.right + 0.5;
});

for (const [locale, short, full] of [
  ['ru', 'Поиск', 'Объект, IP, правило…'], ['en', 'Search', 'Object, IP, rule…'],
] as const) {
  test('Home uses a readable search hint at narrow widths in ' + locale, async ({ page }) => {
    await page.setViewportSize({ width: 1366, height: 900 });
    await setupHome(page, undefined, true, true, locale);
    await page.goto('/app/?period=24h&domain=7');
    const box = page.locator('[data-queue-search]');
    const field = box.getByRole('searchbox', { name: full, exact: true });
    await expect(field).toBeVisible({ timeout: 30_000 });
    await expect(field).toHaveAttribute('title', full);
    const limit = await page.addStyleTag({ content: '[data-queue-search] { max-width: 160px; }' });
    const hint = box.locator('[data-queue-search-short]');
    await expect(hint).toBeVisible();
    await expect(hint).toHaveText(short);
    await field.fill('example');
    await expect(hint).toBeHidden();
    await field.fill('');
    await expect(hint).toBeVisible();
    await limit.evaluate(style => style.remove());
    await page.setViewportSize({ width: 1600, height: 900 });
    await expect(hint).toBeHidden();
    await expect(field).toHaveAttribute('placeholder', full);
  });
}

for (const width of [1000, 1366, 1600]) {
  for (const collapsed of [false, true]) {
    test('Home fits the available width at ' + width + 'px with ' + (collapsed ? 'collapsed' : 'expanded') + ' navigation', async ({ page }, info) => {
      await page.setViewportSize({ width, height: 900 });
      await setupHome(page, undefined, true, true);
      await mockPartialAssessment(page);
      await page.goto('/app/?period=24h&domain=7');
      const list = page.locator('[data-home-list]');
      const scroll = list.locator('.sli-ds-table__scroll');
      await expect(list.locator('tbody tr')).toHaveCount(50, { timeout: 30_000 });
      if (collapsed) await page.getByRole('button', { name: 'Свернуть меню', exact: true }).click();
      await expect(page.locator('[data-sli-shell]')).toHaveAttribute('data-collapsed', String(collapsed));
      await expect(list.getByRole('columnheader')).toHaveCount(9);
      await expect(page.locator('.sli-ds-chart__canvas svg')).toBeVisible();
      await page.evaluate(() => document.fonts.ready);
      const objectNames = page.locator('.sli-ds-top-row__name');
      await expect(objectNames).toHaveText(longHomeObjects);
      expect(await objectNames.evaluateAll(nodes => nodes.map(node => node.getAttribute('title')))).toEqual(longHomeObjects);
      await expect(list.getByRole('row', { name: /Создана задача планировщика/ }).locator('[data-queue-problem] > span'))
        .toHaveAttribute('title', 'Создана задача планировщика. Путь: ' + longHomeObjects[0]);
      const controllerTab = page.getByRole('button', { name: 'Контроллеры', exact: true });
      const topWidget = (await page.locator('[data-trend-objects]').boundingBox())!;
      const controllerBox = (await controllerTab.boundingBox())!;
      expect(controllerBox.x + controllerBox.width).toBeLessThanOrEqual(topWidget.x + topWidget.width);
      const first = list.locator('tbody tr').first();
      const severity = first.locator('.sli-ds-severity');
      expect(await severity.evaluate(node => node.getBoundingClientRect().right <= node.closest('td')!.getBoundingClientRect().right + 0.5)).toBe(true);
      const source = first.locator('td > [data-problems-queue-values] > span').first();
      await expect(source).toHaveText('198.51.100.24');
      expect(await source.evaluate(node => node.scrollWidth <= node.clientWidth + 1)).toBe(true);
      const attempts = list.getByRole('row', { name: /Подбор пароля к одной учётной записи/ }).getByRole('button', { name: /182.340/ });
      expect(await fitsLine(attempts)).toBe(true);

      const pageWidth = await page.evaluate(() => document.documentElement.scrollWidth);
      expect(pageWidth).toBe(width);
      const top = (await list.boundingBox())!.y;
      // Wide layouts now include the assessment and the weekly review above the filters.
      const assessmentAndReview = 94;
      if (width === 1366) {
        console.log(JSON.stringify({ width, collapsed, top }));
        expect(top).toBeCloseTo(568, 0);
      } else {
        expect(top).toBeLessThan(width === 1000 && !collapsed ? 555 : (width === 1000 ? 530 : 475) + assessmentAndReview);
      }
      const horizontal = await scroll.evaluate(node => node.scrollWidth - node.clientWidth);
      expect(horizontal).toBeLessThanOrEqual(1);
      await expect(list.getByRole('columnheader', { name: 'Состояние' })).toBeInViewport({ ratio: 0.98 });
      const toolbar = page.locator('[data-queue-tools]');
      expect(await fitsLine(toolbar.getByRole('button', { name: 'Группы проблем' }).locator('span:visible'))).toBe(true);
      if (width >= 1366) {
        const tabs = (await toolbar.locator('.sli-ds-filter-chips').boundingBox())!;
        const search = (await toolbar.getByRole('searchbox').boundingBox())!;
        expect(Math.abs(tabs.y - search.y)).toBeLessThanOrEqual(4);
        expect(tabs.x + tabs.width).toBeLessThanOrEqual(search.x + 1);
      }
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: info.outputPath('home.png'), animations: 'disabled' });
    });
  }
}

test('Home keeps the toolbar and table usable when the viewport reserves an extra gutter', async ({ page }) => {
  await page.setViewportSize({ width: 1366, height: 900 });
  await setupHome(page, undefined, true, true);
  await page.goto('/app/?period=24h&domain=7');
  const list = page.locator('[data-home-list]');
  await expect(list.locator('tbody tr')).toHaveCount(50, { timeout: 30_000 });
  await page.addStyleTag({ content: '.sli-ds-shell__main { padding-inline-end: 41px; }' });
  const toolbar = page.locator('[data-queue-tools]');
  const controls = await toolbar.locator('.sli-ds-filter-chips, input[type=search], form > label, form > button, [data-column-picker] button')
    .evaluateAll(nodes => nodes.map(node => node.getBoundingClientRect().toJSON()).sort((a, b) => a.x - b.x));
  const frame = (await toolbar.boundingBox())!;
  for (const [index, control] of controls.entries()) {
    expect(control.x).toBeGreaterThanOrEqual(frame.x);
    expect(control.right).toBeLessThanOrEqual(frame.x + frame.width);
    if (index > 0) expect(control.x).toBeGreaterThanOrEqual(controls[index - 1].right - 0.5);
  }
  const scroll = list.locator('.sli-ds-table__scroll');
  expect(await scroll.evaluate(node => node.clientWidth)).toBe(1083);
  expect(await scroll.evaluate(node => node.scrollWidth)).toBe(1083);
});

test('Home restores column sizing and keeps the saved options and menu choice across viewport changes', async ({ page }) => {
  const key = 'sli.problems.layout.user.1';
  const saved = { comfortable: true, rule: false, duration: false };
  await page.addInitScript(({ key, saved }) => localStorage.setItem(key, JSON.stringify(saved)), { key, saved });
  await page.setViewportSize({ width: 1600, height: 900 });
  await setupHome(page, undefined, true, true);
  await page.goto('/app/?period=24h&domain=7');
  const table = page.locator('[data-home-list]');
  const columns = table.getByRole('columnheader');
  await expect(table.locator('tbody tr')).toHaveCount(50, { timeout: 30_000 });
  await expect(columns).toHaveCount(8);
  await expect(table).toHaveAttribute('data-comfortable', 'true');
  await expect(table.getByRole('columnheader', { name: 'Категория' })).toHaveCount(0);
  const initial = await sizing(columns);

  await page.getByRole('button', { name: 'Свернуть меню', exact: true }).click();
  await page.setViewportSize({ width: 1000, height: 900 });
  await expect(page.locator('[data-sli-shell]')).toHaveAttribute('data-collapsed', 'true');
  await expect(columns).toHaveCount(8);
  expect(await sizing(columns)).not.toEqual(initial);
  await page.setViewportSize({ width: 1600, height: 900 });
  await expect(page.locator('[data-sli-shell]')).toHaveAttribute('data-collapsed', 'true');
  await page.getByRole('button', { name: 'Развернуть меню', exact: true }).click();

  await expect.poll(() => sizing(columns)).toEqual(initial);
  await expect(table.locator('[data-queue-time] > small')).toHaveCount(0);
  expect(await page.evaluate(key => JSON.parse(localStorage.getItem(key)!), key)).toEqual(saved);
});
