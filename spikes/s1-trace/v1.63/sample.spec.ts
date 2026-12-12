import { test, expect } from '@playwright/test';
import { startServer } from '../server.mjs';

let srv: { server: { close: (cb: () => void) => void }; port: number };
let baseUrl: string;

test.beforeAll(async () => {
  srv = await startServer(0);
  baseUrl = `http://127.0.0.1:${srv.port}`;
});

test.afterAll(async () => {
  await new Promise<void>((r) => srv.server.close(r));
});

test('browser navigation, fetch, and console events', async ({ page }) => {
  await page.goto(`${baseUrl}/app`);
  const data = await page.evaluate(() => (window as unknown as { runFetch: () => Promise<unknown> }).runFetch());
  expect(data).toMatchObject({ receivedAuth: 'Bearer bearer_secret_abc' });
});

test('api request fixture traffic', async ({ request }) => {
  const res = await request.post(`${baseUrl}/api/echo`, {
    headers: { Authorization: 'Bearer req_fixture_token' },
    data: { via: 'request-fixture' },
  });
  expect(res.status()).toBe(200);
});
