// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: AGPL-3.0-or-later
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { defineConfig, devices } from '@playwright/test';

const baseURL = process.env.PLAYWRIGHT_BASE_URL || 'http://localhost:5200';
const skipWebServer = process.env.PLAYWRIGHT_SKIP_WEBSERVER === '1';
const e2eEnv = (k: string, gen: () => string) => (process.env[k] = process.env[k]?.trim() || gen());
const e2eAdminCred = e2eEnv('E2E_ADMIN_PASSWORD', () => `E2eAdmin!1${crypto.randomBytes(12).toString('hex')}`);
const e2eAnalystCred = e2eEnv('E2E_ANALYST_PASSWORD', () => `E2eAnalyst!1${crypto.randomBytes(12).toString('hex')}`);

export default defineConfig({
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  timeout: 45_000,
  expect: {
    timeout: 10_000,
  },
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    headless: true,
  },
  projects: [
    {
      name: 'chromium',
      testDir: './e2e',
      use: { ...devices['Desktop Chrome'] },
    },
    {
      name: 'chromium-qa',
      testDir: '../tests/Tum.Siem.Web.E2E',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
  webServer: skipWebServer
    ? undefined
    : {
        command:
          'dotnet run --project ../Tum.Siem.Server/Tum.Siem.Server.csproj --urls http://localhost:5200',
        url: `${baseURL}/api/status`,
        reuseExistingServer: !process.env.CI,
        timeout: 120_000,
        env: {
          ...process.env,
          ASPNETCORE_ENVIRONMENT: 'Production',
          TUM_ADMIN_PASSWORD: e2eAdminCred,
          TUM_ANALYST_PASSWORD: e2eAnalystCred,
          // One browser from one IP: keep the per-IP /api/status limiter (default 60/min) from failing fast runs.
          Status__RateLimitPerMinute: process.env.Status__RateLimitPerMinute || '6000',
          TUM_AUTH_SECRET: e2eEnv('TUM_AUTH_SECRET', () => crypto.randomBytes(32).toString('hex')),
          Siem__StorageDirectory: e2eEnv('Siem__StorageDirectory', () => fs.mkdtempSync(path.join(os.tmpdir(), 'tum-opensiem-e2e-'))),
        },
      },
});
