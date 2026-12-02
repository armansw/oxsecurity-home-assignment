import { defineConfig, devices } from '@playwright/test';

/**
 * The production build of the UI in all three browser engines, on desktop and phone viewports. The API is mocked
 * per test (e2e/ui.e2e.ts), so this runs without the backend.
 *
 *   npx playwright install --with-deps   # once
 *   npm run test:e2e                      # E2E_PROJECTS=chromium-desktop,chromium-phone to run a subset
 */
const all = [
  { name: 'chromium-desktop', use: { ...devices['Desktop Chrome'] } },
  { name: 'firefox-desktop', use: { ...devices['Desktop Firefox'] } },
  { name: 'webkit-desktop', use: { ...devices['Desktop Safari'] } },
  { name: 'chromium-phone', use: { ...devices['Pixel 7'] } },
  { name: 'webkit-phone', use: { ...devices['iPhone 15'] } },
];
const only = process.env.E2E_PROJECTS?.split(',');

export default defineConfig({
  testDir: './e2e',
  testMatch: '*.e2e.ts',
  fullyParallel: true,
  forbidOnly: process.env.CI !== undefined,
  retries: process.env.CI !== undefined ? 1 : 0,
  workers: process.env.CI !== undefined ? 2 : 1,
  reporter: process.env.CI !== undefined ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: { baseURL: 'http://127.0.0.1:4173', trace: 'retain-on-failure' },
  projects: only === undefined ? all : all.filter((p) => only.includes(p.name)),
  webServer: {
    command: 'npx vite build && npx vite preview --host 127.0.0.1 --port 4173 --strictPort',
    url: 'http://127.0.0.1:4173',
    reuseExistingServer: process.env.CI === undefined,
    timeout: 180_000,
  },
});
