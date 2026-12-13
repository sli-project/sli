import { expect, test } from '@playwright/test';
import { setupHome } from './home-fixture';
import { fileURLToPath } from 'node:url';

test.use({ viewport: { width: 1600, height: 1000 }, channel: process.env.SLI_BROWSER_CHANNEL });

test('Home queue and domain context — active attack', async ({ page }) => {
  await setupHome(page);
  await page.goto('/app/');
  const list = page.locator('[data-home-list]');
  const row = list.locator('tbody tr').first();
  await expect(page.locator('[data-problems-context] table')).toHaveCount(2, { timeout: 30000 });
  await expect(list).toContainText('Показано 1–17 из 17');
  await page.screenshot({ path: fileURLToPath(new URL('./home-redesign-b.png', import.meta.url)), animations: 'disabled' });
  const boxes = await page.locator('[data-queue-tools], [data-home-list] .sli-ds-table__scroll, [data-home-list] .sli-ds-table__footer, [data-home-block]')
    .evaluateAll(nodes => nodes.map(node => node.getBoundingClientRect().toJSON()));
  const [toolbar, table, footer, left, right] = boxes;
  expect(toolbar.height).toBe(89);
  expect(left.width).toBeGreaterThan(650);
  expect(right.left - left.right).toBe(12);
  expect(toolbar.bottom).toBe(table.top);
  expect(table.height).toBe(430);
  expect(table.bottom).toBe(footer.top);
  expect(footer.bottom).toBeLessThan(left.top);
  expect(left.top).toBe(right.top);
  expect(left.width).toBeCloseTo((toolbar.width + 2 - 12) / 2, 0);
  expect(right.width).toBeCloseTo(left.width, 0);
  expect((await row.boundingBox())?.height).toBe(54);
  await expect(page.locator('[data-queue-search]')).toHaveCSS('width', '240px');
  await row.getByRole('checkbox').check();
  await expect(page.locator('[data-queue-bulk]')).toContainText('Выбрано: 1');
  await page.getByText('Снять выделение').click();
  await page.getByText('Свободно').click();
  await page.getByText('Колонки', { exact: true }).click();
  await page.getByText('Категория / правило').click();
  await expect(list.getByRole('columnheader', { name: 'Категория' })).toHaveCount(0);
  await page.reload();
  await expect(row).toBeVisible();
  await expect(list.getByRole('columnheader', { name: 'Категория' })).toHaveCount(0);
  expect((await row.boundingBox())?.height).toBe(62);
  await page.evaluate(() => { document.documentElement.dataset.theme = 'light'; });
  await expect(list).toHaveCSS('background-color', 'rgb(255, 255, 255)');
  await expect(row.locator('[data-severity=critical]')).toHaveCSS('color', 'rgb(159, 18, 57)');
  await page.getByText('Компактно', { exact: true }).click();
  expect((await row.boundingBox())?.height).toBe(54);
  await page.setViewportSize({ width: 1100, height: 1000 });
  const panels = await page.locator('[data-home-block]').evaluateAll(nodes => nodes.map(n => n.getBoundingClientRect().toJSON()));
  expect(panels[1].top).toBeGreaterThan(panels[0].bottom);
});
