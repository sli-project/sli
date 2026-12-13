import { expect, test, type Locator } from '@playwright/test';
import { fileURLToPath } from 'node:url';
import { setupHome } from './home-fixture';

test.use({ timezoneId: 'Asia/Bangkok', channel: process.env.SLI_BROWSER_CHANNEL,
  launchOptions: { executablePath: process.env.SLI_TEST_CHROMIUM_EXECUTABLE_PATH } });

async function checkBox(locator: Locator, expected: number[]) {
  const box = await locator.boundingBox();
  expect(box, String(locator)).not.toBeNull();
  const actual = [box!.x, box!.y, box!.width, box!.height];
  expected.forEach((value, i) => {
    expect(Math.abs(actual[i] - value), locator + ' box ' + actual).toBeLessThanOrEqual(4);
  });
}

for (const width of [1000, 1280, 1366, 1600]) {
  test('Home at ' + width + 'px', async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await setupHome(page);
    await page.goto('/app/?period=24h');
    const grid = page.locator('[data-problems-trend]');
    const list = page.locator('[data-home-list]');
    await expect(grid.locator('.sli-ds-chart__canvas svg')).toBeVisible({ timeout: 30000 });
    await expect(list.locator('tbody tr').first()).toBeVisible();
    await expect(page.locator('[data-problems-context] table')).toHaveCount(2);
    await page.evaluate(() => document.fonts.ready);
    await page.screenshot({ path: fileURLToPath(new URL('./home-width-' + width + '.png', import.meta.url)),
      animations: 'disabled' });

    const narrow = width === 1000;
    const twoColumns = width <= 1280;
    const top = narrow ? 146 : 106;
    const tableY = narrow ? 714 : twoColumns ? 674 : 449;
    const header = page.locator('.sli-ds-header__row').filter({ has: page.locator('.sli-ds-segmented') });
    await checkBox(header.locator('h1'), [240, 63, 104, 28]);
    await checkBox(header.locator('.sli-ds-select__trigger'), [365, 61, 132, 32]);
    await checkBox(header.locator('.sli-ds-segmented'), [507, 61, 188, 32]);
    await checkBox(header.locator('.sli-ds-since-login'), narrow ? [240, 107, 263, 22] : [838, 66, 263, 22]);
    await checkBox(header.locator('.sli-ds-header-right button').first(),
      [narrow ? 728 : width === 1600 ? 1328 : 1271, narrow ? 102 : 61, 102, 32]);
    await checkBox(header, [240, 60, width - 256, narrow ? 74 : 34]);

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
    const toggle = header.locator('.sli-ds-header-right button').last();
    await toggle.scrollIntoViewIfNeeded();
    await expect(toggle).toBeInViewport({ ratio: 0.99 });
  });
}
