import { expect, test, type Page, type Request } from '@playwright/test';

/**
 * The production build in real browser engines (see playwright.config.ts), with the API mocked at the network
 * layer: what is tested is the UI's own behaviour in each engine, not the backend.
 */
const SCAN_ID = '0b7f8a3e-1c2d-4e5f-8a9b-0c1d2e3f4a5b';
const REPO = 'https://github.com/acme/widgets';
const base = { scanId: SCAN_ID, repoUrl: REPO, attempt: 1, createdAt: '2026-11-10T10:00:00.000Z' };
const finished = {
  ...base,
  status: 'Finished',
  commitSha: 'c5cb68a7084e4ae7dcc60e6a98768720a81841e8',
  startedAt: base.createdAt,
  finishedAt: '2026-11-10T10:00:12.300Z',
  criticalCount: 1,
  stats: { reportBytes: 1_572_864, vulnerabilitiesScanned: 1234, malformedSkipped: 0, durationMs: 12_300, peakMemoryMb: 87 },
  criticalVulnerabilities: [
    {
      id: 'CVE-2024-0001',
      pkgName: 'lodash',
      installedVersion: '4.17.20',
      fixedVersion: '4.17.21',
      severity: 'CRITICAL',
      title: 'Prototype pollution',
      description: 'Bad things.',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-0001',
      target: 'package-lock.json',
      pkgType: 'npm',
      cvssScore: 9.8,
      publishedDate: '2024-01-01T00:00:00Z',
    },
  ],
  nextCursor: null,
};

/**
 * Mock every API call; returns the error reports that reached POST /api/client-errors.
 * Playwright's WebKit does not expose sendBeacon request bodies (postData is null there), so the bodies are read
 * from a page-side spy on sendBeacon, while the route still proves each report went over the network.
 */
async function mockApi(page: Page): Promise<unknown[]> {
  const reports: unknown[] = [];
  let polls = 0;
  await page.addInitScript(() => {
    const sent: Blob[] = [];
    (window as unknown as { __cgSent: Blob[] }).__cgSent = sent;
    const original = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = (url, data) => {
      if (data instanceof Blob) sent.push(data);
      return original(url, data);
    };
  });
  await page.route('**/api/**', async (route, request: Request) => {
    const url = new URL(request.url());
    if (url.pathname === '/api/client-errors') {
      const index = reports.length;
      reports.push(null);
      const body: unknown =
        request.postDataJSON() ??
        JSON.parse(await page.evaluate((i) => (window as unknown as { __cgSent: Blob[] }).__cgSent[i]?.text() ?? 'null', index));
      reports[index] = body;
      return route.fulfill({ status: 204 });
    }
    if (url.pathname === '/api/scan' && request.method() === 'POST') {
      return route.fulfill({ status: 202, json: { scanId: SCAN_ID, status: 'Queued' } });
    }
    if (url.pathname === `/api/scan/${SCAN_ID}`) {
      polls += 1;
      return route.fulfill({ json: polls === 1 ? { ...base, status: 'Scanning', phase: 'scanning', progressPct: 40, startedAt: base.createdAt } : finished });
    }
    // Memory meter and self-test panel: unavailable here, which the UI must handle without breaking.
    return route.fulfill({ status: 404, json: { error: { code: 'ROUTE_NOT_FOUND', message: 'not mocked' } } });
  });
  return reports;
}

function collectPageErrors(page: Page): Error[] {
  const errors: Error[] = [];
  page.on('pageerror', (e) => errors.push(e));
  return errors;
}

test('scans a repository end to end and shows its critical findings', async ({ page }) => {
  const errors = collectPageErrors(page);
  const reports = await mockApi(page);
  await page.goto('/');
  await page.getByLabel('Repository URL').fill(REPO);
  await page.getByRole('button', { name: 'Start' }).click();
  await expect(page.getByText('CVE-2024-0001')).toBeVisible({ timeout: 15_000 });
  await expect(page.getByRole('heading', { name: 'Results' })).toBeVisible();
  expect(errors).toEqual([]);
  expect(reports).toEqual([]);
});

test('fits the viewport: no horizontal scrolling', async ({ page }) => {
  await mockApi(page);
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Code Guardian' })).toBeVisible();
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});

test('first HTML stays small and opts into safe-area insets', async ({ request }) => {
  const html = await (await request.get('/')).text();
  expect(html.length).toBeLessThan(8 * 1024);
  expect(html).toContain('viewport-fit=cover');
});

test('reports a bundle that fails to load, through the inline probe', async ({ page }) => {
  const reports = await mockApi(page);
  await page.route('**/assets/*.js', (route) => route.fulfill({ status: 500, body: 'boom' }));
  await page.goto('/');
  await expect.poll(() => reports.filter(Boolean).length, { timeout: 10_000 }).toBeGreaterThan(0);
  expect(reports[0]).toMatchObject({ kind: 'error' });
});

test('reports an uncaught error thrown after start-up', async ({ page }) => {
  const reports = await mockApi(page);
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Code Guardian' })).toBeVisible();
  await page.evaluate(() => {
    setTimeout(() => {
      throw new Error('late failure');
    }, 0);
  });
  await expect.poll(() => reports.filter(Boolean).length, { timeout: 10_000 }).toBeGreaterThan(0);
  expect(reports[0]).toMatchObject({ kind: 'error', message: expect.stringContaining('late failure') });
});
