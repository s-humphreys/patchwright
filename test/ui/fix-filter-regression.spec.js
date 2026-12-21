import { test, expect } from '@playwright/test';
import { readFile } from 'node:fs/promises';

const finding = (repository, upgrade, extra = {}) => ({
  image: `acr.io/${repository}:1`, repository, registry: 'acr.io',
  owner: { class: 'engineering', team: 'orders' }, priority: '',
  actionable: false, reasons: ['no actionable rule matched'],
  counts: {}, provider_assessed: true, scanned: true, remediation_checked: true,
  signals: ['kev', 'end-of-life'], upgrade, ...extra,
});

async function useFindings(page, findings) {
  const body = { assessment: { generated_at: '2026-11-21T10:00:00Z' }, findings };
  await page.route('**/api/v1/findings*', route => route.fulfill({ json: body }));
}

test('unmatched policy reasons do not expose the removed terminology', async ({ page }) => {
  await useFindings(page, [finding('stuck', { resolved: true, available: false }, { vulns: [] })]);
  await page.goto('/?fixable=false&grouped=false');
  const row = page.locator('#findings tbody tr').first();
  await expect(row).toContainText('stuck');
  await expect.soft(row).not.toContainText(/actionable/i);
  const titles = await row.locator('[title]').evaluateAll(nodes => nodes.map(n => n.title));
  expect.soft(titles.join(' ')).not.toMatch(/actionable/i);
  await row.click();
  await expect(page.locator('#detail')).not.toContainText(/actionable/i);
});

test('unknown remediation is counted as hidden in grouped and ungrouped searches', async ({ page }) => {
  await useFindings(page, [
    finding('unknown-one', undefined, { remediation_checked: false }),
    finding('unknown-two', { resolved: false }),
  ]);
  await page.goto('/?actionable=true&fixable=true');
  await expect(page.locator('#findings tbody tr')).toHaveCount(0);
  await expect(page.locator('#queueCount')).toContainText('2 findings without a fix hidden');
  await expect(page).not.toHaveURL(/actionable=/);
  await page.locator('#groupRows').uncheck();
  await expect(page.locator('#queueCount')).toContainText('2 findings without a fix hidden');
  await page.locator('#search').fill('unknown-one');
  await expect(page.locator('#queueCount')).toContainText('1 finding without a fix hidden');
  await page.locator('#onlyFixable').uncheck();
  await expect(page.locator('#findings tbody tr')).toHaveCount(1);
  await page.reload();
  await expect(page.locator('#onlyFixable')).not.toBeChecked();
  await expect(page.locator('#findings tbody tr')).toHaveCount(1);
});

test('each breakdown signal drills into a no-fix-only estate', async ({ page }) => {
  await useFindings(page, [finding('stuck', { resolved: true, available: false }, {
    priority: 'urgent', actionable: true, reasons: ['matched actionable rule "urgent"'],
  })]);
  await page.route('**/api/v1/owners', route => route.fulfill({ json: { owners: [{
    class: 'engineering', team: 'orders', total: 1, urgent: 1, known_exploited: 1, end_of_life: 1,
    cves: {},
  }] } }));
  await page.goto('/');
  for (const attr of ['data-drill-urgency="urgent"', 'data-drill-signal="kev"', 'data-drill-signal="end-of-life"']) {
    await page.locator('#onlyFixable').check();
    await page.locator(`#breakdown a[${attr}]`).click();
    await expect(page.locator('#onlyFixable')).not.toBeChecked();
    await expect(page.locator('#findings tbody tr')).toHaveCount(1);
    await expect(page.locator('#queueCount')).toContainText('1 findings');
  }
});

// The breakdown counts findings; the grouped queue shows one row per work item, so
// two tags of one service are one row. The count line is what carries the number.
test('a breakdown count matches the findings the queue covers for a multi-tag service', async ({ page }) => {
  const first = finding('stuck', { kind: 'base', name: 'python', resolved: true, available: false }, {
    priority: 'urgent', actionable: true, reasons: ['matched actionable rule "urgent"'],
  });
  const second = { ...first, image: 'acr.io/stuck:2', tag: '2' };
  await useFindings(page, [first, second]);
  await page.route('**/api/v1/owners', route => route.fulfill({ json: { owners: [{
    class: 'engineering', team: 'orders', total: 2, urgent: 2, known_exploited: 2, end_of_life: 2,
    cves: {},
  }] } }));
  await page.goto('/');
  await page.locator('#breakdown a[data-drill-urgency="urgent"]').click();
  await expect(page.locator('#onlyFixable')).not.toBeChecked();
  await expect(page.locator('#findings tbody tr')).toHaveCount(1);
  await expect(page.locator('#queueCount')).toContainText('covering 2 findings');
  await page.locator('#groupRows').uncheck();
  await expect(page.locator('#findings tbody tr')).toHaveCount(2);
});

test('CVE view and CSV export follow the fix toggle', async ({ page }) => {
  await useFindings(page, [
    finding('movable', { resolved: true, available: true, actionable: true },
      { vulns: [{ id: 'CVE-2026-1001', severity: 'high' }] }),
    finding('stuck', { resolved: true, available: false },
      { vulns: [{ id: 'CVE-2026-1002', severity: 'high' }] }),
  ]);
  await page.goto('/');
  await expect(page.locator('#findings tbody tr')).toHaveCount(1);
  let downloadPromise = page.waitForEvent('download');
  await page.locator('#exportCsv').click();
  let download = await downloadPromise;
  let csv = await readFile(await download.path(), 'utf8');
  expect(csv).toContain('movable');
  expect(csv).not.toContain('stuck');
  await page.locator('#tabCVEs').click();
  await expect(page.locator('#cves')).toContainText('CVE-2026-1001');
  await expect(page.locator('#cves')).not.toContainText('CVE-2026-1002');
  await page.locator('#onlyFixable').uncheck();
  await expect(page.locator('#cves')).toContainText('CVE-2026-1002');
  await page.locator('#tabQueue').click();
  downloadPromise = page.waitForEvent('download');
  await page.locator('#exportCsv').click();
  download = await downloadPromise;
  csv = await readFile(await download.path(), 'utf8');
  expect(csv).toContain('movable');
  expect(csv).toContain('stuck');
});
