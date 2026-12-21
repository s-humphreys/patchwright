// The queue page in a browser: it opens on the queue, not on a row of headline
// tiles, and the filters that could narrow to what the tiles counted are still there.
import { test, expect } from '@playwright/test';
import { readFile } from 'node:fs/promises';

test.describe('queue page', () => {
  test('has no summary tiles and still renders the queue', async ({ page }) => {
    await page.goto('/');
    await expect(page.locator('#findings tbody tr')).toHaveCount(2);
    await expect(page.locator('#findings')).toContainText('payments-api');

    await expect(page.locator('#tiles')).toHaveCount(0);
    await expect(page.locator('.tile, .tilegroup')).toHaveCount(0);
    await expect(page.getByText('What the scan found, and what is left')).toHaveCount(0);
    await expect(page.getByText('The sharp end')).toHaveCount(0);
    await expect(page.getByText('what these mean')).toHaveCount(0);
  });

  test('known-exploited and end-of-life are still reachable through the signal filter', async ({ page }) => {
    await page.goto('/');
    await expect(page.locator('#findings tbody tr')).toHaveCount(2);
    const filter = page.locator('#signalFilter');
    await filter.locator('summary').click();
    const menu = filter.locator('.ms-menu');
    await expect(menu).toContainText('kev');
    await expect(menu).toContainText('end-of-life');
  });

  test('the default fix filter exposes hidden findings when unticked', async ({ page }) => {
    const body = JSON.parse(await readFile(new URL('./fixtures/findings.json', import.meta.url), 'utf8'));
    body.findings.push({
      image: 'acr.io/stuck:1', repository: 'stuck', registry: 'acr.io',
      owner: { class: 'engineering', team: 'orders' }, priority: 'urgent',
      actionable: false, counts: {}, provider_assessed: true, scanned: true,
      remediation_checked: true, signals: ['kev'],
      upgrade: { kind: 'base', resolved: true, available: false },
    });
    await page.route('**/api/v1/findings*', async (route) => {
      await route.fulfill({ json: body });
    });
    await page.goto('/');
    await expect(page.locator('#onlyFixable')).toBeChecked();
    await expect(page.locator('#findings tbody tr')).toHaveCount(2);
    await expect(page.locator('#queueCount')).toContainText('1 finding without a fix hidden');
    await page.locator('#onlyFixable').uncheck();
    await expect(page.locator('#findings tbody tr')).toHaveCount(3);
    await expect(page.locator('#findings')).toContainText('stuck');
    await expect(page.locator('#queueCount')).not.toContainText('hidden');

    await page.goto('/?fixable=false&team=orders&actionable=true');
    await expect(page.locator('#onlyFixable')).not.toBeChecked();
    await expect(page.locator('#findings tbody tr')).toHaveCount(2);
    await expect(page.locator('#findings')).toContainText('stuck');
    await expect(page).not.toHaveURL(/actionable=/);
  });
});
