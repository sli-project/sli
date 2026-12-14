import { expect, test } from '@playwright/test';
import { setupHome, mockPartialAssessment } from './home-fixture';

test.use({ timezoneId: 'Asia/Bangkok', channel: process.env.SLI_BROWSER_CHANNEL,
  launchOptions: { executablePath: process.env.SLI_TEST_CHROMIUM_EXECUTABLE_PATH } });

for (const locale of ['ru', 'en'] as const) {
  for (const width of [1000, 1366, 1600]) {
    test('Home keeps the queue and partial AD coverage visible with expanded navigation at ' + width + 'px in ' + locale, async ({ page }, info) => {
      await page.setViewportSize({ width, height: 900 });
      const labels = locale === 'ru'
        ? ['Вход после подбора пароля', 'Перебор учётных записей', 'Очищен журнал безопасности', 'Использована приманка', 'Создана задача планировщика']
        : ['Sign-in after repeated password attempts', 'Password spray', 'Security log cleared', 'Account decoy used', 'Scheduled task created'];
      await setupHome(page, undefined, true, true, locale, labels);
      await mockPartialAssessment(page);
      await page.goto('/app/?period=24h&domain=7');
      const list = page.locator('[data-home-list]');
      const scroll = list.locator('.sli-ds-table__scroll');
      const grid = page.locator('[data-problems-trend]');
      await expect(list.locator('tbody tr')).toHaveCount(50, { timeout: 30_000 });
      await expect(page.locator('[data-sli-shell]')).toHaveAttribute('data-collapsed', 'false');
      // Reserve room for desktop gutters, including the vertical scrollbar.
      await page.addStyleTag({ content: '.sli-ds-shell__main { padding-inline-end: 41px; }' });
      const summary = page.locator('.sli-domain-score summary');
      await expect(summary.locator('.sli-domain-score__value')).toHaveText(locale === 'ru' ? 'Проверено 6 из 8' : '6 of 8 checked');
      await expect(grid.locator('.sli-ds-chart__canvas svg')).toBeVisible();
      await expect(grid.locator('.sli-ds-analytics-widget__count')).toHaveText('52');
      await expect(grid.locator('.sli-ds-sev-row__count')).toHaveText(['2', '9', '2', '39']);
      await expect(page.locator('[data-queue-tools] .sli-ds-chip strong')).toHaveText(['55', '52', '3', '1', '4', '60']);
      await page.evaluate(() => document.fonts.ready);
      await page.screenshot({ path: info.outputPath('home-' + width + '-' + locale + '.png'), animations: 'disabled' });
      const metrics = await scroll.evaluate(node => ({
        available: node.clientWidth, table: node.scrollWidth, top: Math.round(node.getBoundingClientRect().top),
        documentWidth: document.documentElement.scrollWidth,
        completeRows: [...node.querySelectorAll('tbody tr')].filter(row => row.getBoundingClientRect().bottom <= innerHeight).length,
      }));
      console.log(JSON.stringify({ locale, width, ...metrics }));
      expect(metrics.documentWidth).toBe(width);
      expect(metrics.available).toBe(width - 283);
      expect(metrics.table).toBe(metrics.available);
      // Keep the wide layout at its current height with five long legend labels.
      const wideTop = width === 1366 ? 568 : locale === 'ru' ? 528 : 505;
      expect(metrics.top).toBeLessThanOrEqual(width === 1000 ? 580 : wideTop + 4);
      expect(metrics.completeRows).toBeGreaterThanOrEqual(4);
      const columns = list.getByRole('columnheader');
      await expect(columns).toHaveCount(9);
      const headers = page.locator('[data-home-list] th, .sli-ds-analytics-widget__head, .sli-ds-analytics-widget__title');
      expect(await headers.evaluateAll(nodes => nodes.filter(node =>
        node.scrollWidth > node.clientWidth + 1 || node.scrollHeight > node.clientHeight + 1).map(node => node.textContent))).toEqual([]);
      await expect(summary).toBeInViewport({ ratio: 0.99 });
      const period = page.locator('.sli-ds-segmented button');
      await expect(period.first()).toHaveAttribute('aria-pressed', 'true');
      await expect(period.last()).toBeInViewport({ ratio: 0.99 });
      await expect(page.locator('[data-queue-tools] .sli-ds-chip[aria-pressed=true]')).toBeInViewport({ ratio: 0.99 });
      const multiple = list.locator('button[title="i.petrova, Domain Admins"]');
      await expect(multiple).toHaveText('i.petrova+1');
      expect(await multiple.evaluate(node => node.scrollWidth <= node.clientWidth + 1)).toBe(true);
      const objects = grid.locator('.sli-ds-top-row');
      const readable = (index: number) => objects.nth(index).locator('.sli-ds-top-row__name').evaluate(node =>
        node.scrollWidth <= node.clientWidth + 1 && node.scrollHeight <= node.clientHeight + 1);
      await objects.first().hover();
      expect(await readable(0)).toBe(true);
      await page.mouse.move(0, 0);
      await grid.locator('[data-trend-objects] .sli-ds-mini-tabs button').last().press('Tab');
      await expect(objects.first()).toBeFocused();
      expect(await readable(0)).toBe(true);
      await page.keyboard.press('Tab');
      await expect(objects.nth(1)).toBeFocused();
      expect(await readable(1)).toBe(true);
      await page.screenshot({ path: info.outputPath('focus-' + width + '-' + locale + '.png'), animations: 'disabled' });
      await period.first().focus();
      expect(Math.round((await scroll.boundingBox())!.y)).toBe(metrics.top);
      if (width !== 1000) return;

      const modes = grid.locator('[data-trend-heading] button');
      await modes.last().press('Enter');
      await expect(modes.last()).toHaveAttribute('aria-pressed', 'true');
      await expect(grid.locator('.sli-ds-chart-legend [aria-hidden=false] .sli-ds-legend-item')).toHaveText(labels);
      expect(Math.round((await scroll.boundingBox())!.y)).toBe(metrics.top);
      await expect(grid.locator('.sli-ds-chart__canvas svg')).toBeVisible();
      await page.screenshot({ path: info.outputPath('kinds-' + locale + '.png'), animations: 'disabled' });
      await modes.first().press('Enter');
      await expect(modes.first()).toHaveAttribute('aria-pressed', 'true');
      const tabs = grid.locator('[data-trend-objects] .sli-ds-mini-tabs button');
      await tabs.last().press('Enter');
      const controllers = grid.locator('.sli-ds-dc-table');
      await expect(controllers.getByRole('columnheader')).toHaveCount(4);
      expect(await controllers.evaluate(node => node.clientWidth <= node.parentElement!.clientWidth)).toBe(true);
      await tabs.first().press('Enter');
      await expect(grid.locator('.sli-ds-top-row')).toHaveCount(5);

      await summary.press('Enter');
      await expect(page.locator('.sli-domain-score__checks li')).toHaveCount(8);
      await summary.press('Enter');
      const review = page.locator('.sli-weekly-review > button');
      await review.press('Enter');
      const drawer = page.getByRole('dialog');
      await expect(drawer).toBeVisible();
      await expect(drawer).toBeInViewport({ ratio: 0.98 });
      await page.keyboard.press('Escape');
      await expect(review).toBeFocused();

      const picker = page.locator('[data-column-picker] > button');
      await picker.press('Enter');
      const category = page.locator('[data-column-picker]').getByRole('checkbox').first();
      await category.press('Space');
      await expect(columns).toHaveCount(8);
      await page.keyboard.press('Escape');
      await expect(picker).toBeFocused();
      expect(await scroll.evaluate(node => node.scrollWidth - node.clientWidth)).toBe(0);
      await period.nth(1).press('Enter');
      await expect(period.nth(1)).toHaveAttribute('aria-pressed', 'true');
      await expect(columns).toHaveCount(8);
      await expect(page.locator('[data-sli-shell]')).toHaveAttribute('data-collapsed', 'false');
    });
  }
}
