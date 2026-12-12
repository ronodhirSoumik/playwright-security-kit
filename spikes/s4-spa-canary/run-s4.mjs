import http from 'node:http';
import { chromium } from 'playwright';

const CANARY_TOKEN = 'pwa7k2';
const CANARY_PAYLOAD = `${CANARY_TOKEN}"><i data-pwa=${CANARY_TOKEN}>`;

function escapeHtml(s) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url ?? '/', 'http://127.0.0.1');
  const q = url.searchParams.get('q') ?? '';
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });

  if (url.pathname === '/spa-unsafe') {
    res.end(`<!doctype html><html><body><div id="app">Loading...</div><script>
      setTimeout(() => {
        const q = new URLSearchParams(location.search).get('q') || '';
        document.getElementById('app').innerHTML = 'Results for: ' + q;
      }, 40);
    </script></body></html>`);
    return;
  }

  if (url.pathname === '/spa-safe') {
    res.end(`<!doctype html><html><body><div id="app">Loading...</div><script>
      setTimeout(() => {
        const q = new URLSearchParams(location.search).get('q') || '';
        document.getElementById('app').textContent = 'Results for: ' + q;
      }, 40);
    </script></body></html>`);
    return;
  }

  if (url.pathname === '/spa-ignored') {
    res.end(`<!doctype html><html><body><div id="app">Static SPA Home</div></body></html>`);
    return;
  }

  if (url.pathname === '/ssr-unsafe') {
    res.end(`<!doctype html><html><body><p>Search: ${q}</p></body></html>`);
    return;
  }

  if (url.pathname === '/ssr-safe') {
    res.end(`<!doctype html><html><body><p>Search: ${escapeHtml(q)}</p></body></html>`);
    return;
  }

  res.end('ok');
});

await new Promise((r) => server.listen(0, '127.0.0.1', r));
const port = server.address().port;
const baseUrl = `http://127.0.0.1:${port}`;

const browser = await chromium.launch({ channel: 'msedge', headless: true });
const context = await browser.newContext();

try {
  for (const pathName of ['/spa-unsafe', '/spa-safe', '/spa-ignored', '/ssr-unsafe', '/ssr-safe']) {
    const target = `${baseUrl}${pathName}?q=${encodeURIComponent(CANARY_PAYLOAD)}`;
    const page = await context.newPage();
    let rawHtml = '';
    page.on('response', async (resp) => {
      if (resp.url() === target && resp.request().resourceType() === 'document') {
        rawHtml = await resp.text();
      }
    });

    await page.goto(target, { waitUntil: 'networkidle' });
    // Give delayed SPA render timers a short settle window (as SPAs often render via setTimeout/promises)
    await page.waitForTimeout(100);

    const rawUnencoded = rawHtml.includes(CANARY_PAYLOAD);
    const domElementInjected = (await page.locator(`[data-pwa="${CANARY_TOKEN}"]`).count()) > 0;
    const domTextContainsToken = await page.evaluate((tok) => (document.body?.innerText ?? '').includes(tok), CANARY_TOKEN);

    console.log(
      JSON.stringify({
        path: pathName,
        rawUnencoded,
        domElementInjected,
        domTextContainsToken,
        verdict: rawUnencoded || domElementInjected ? 'FINDING' : 'CLEAN',
      }),
    );
    await page.close();
  }
} finally {
  await browser.close();
  await new Promise((r) => server.close(r));
}
