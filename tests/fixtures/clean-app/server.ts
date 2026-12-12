import http from 'node:http';
import type { RecordedRequest, StartedFixtureServer } from '../vulnerable-app/server.js';

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Starts a hardened local HTTP fixture server that must produce zero findings above `info`.
 */
export async function startCleanApp(): Promise<StartedFixtureServer> {
  const recordedRequests: RecordedRequest[] = [];

  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    recordedRequests.push({
      method: (req.method ?? 'GET').toUpperCase(),
      url: url.pathname + url.search,
      headers: req.headers,
    });

    const strictHeaders = {
      'Content-Security-Policy': "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
    };

    if (url.pathname === '/') {
      res.writeHead(200, {
        ...strictHeaders,
        'Content-Type': 'text/html; charset=utf-8',
        'Set-Cookie': 'session_id=clean_cookie_secret_abc; Path=/; HttpOnly; SameSite=Lax',
      });
      res.end(`<!doctype html>
<html>
  <body>
    <h1>Clean App</h1>
    <script>
      console.log('clean boot ok');
    </script>
  </body>
</html>`);
      return;
    }

    if (url.pathname === '/api/data') {
      res.writeHead(200, {
        ...strictHeaders,
        'Content-Type': 'application/json',
      });
      res.end(JSON.stringify({ ok: true, items: ['a', 'b'] }));
      return;
    }

    if (url.pathname === '/api/protected') {
      if (req.headers['authorization'] !== 'Bearer clean_token') {
        res.writeHead(401, { ...strictHeaders, 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Unauthorized' }));
        return;
      }
      res.writeHead(200, { ...strictHeaders, 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ user: 'alice', secret: 'ok' }));
      return;
    }

    if (url.pathname === '/search') {
      const q = url.searchParams.get('q') ?? '';
      res.writeHead(200, { ...strictHeaders, 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html><html><body><p>Results for: ${escapeHtml(q)}</p></body></html>`);
      return;
    }

    if (url.pathname === '/spa-safe.js') {
      res.writeHead(200, {
        ...strictHeaders,
        'Content-Type': 'application/javascript; charset=utf-8',
      });
      res.end(`setTimeout(() => {
        const q = new URLSearchParams(location.search).get('q') || '';
        document.getElementById('app').textContent = 'Query: ' + q;
      }, 20);`);
      return;
    }

    if (url.pathname === '/spa-safe') {
      res.writeHead(200, { ...strictHeaders, 'Content-Type': 'text/html; charset=utf-8' });
      res.end(
        '<!doctype html><html><body><div id="app">Loading</div><script src="/spa-safe.js"></script></body></html>',
      );
      return;
    }

    if (url.pathname === '/spa-catchall') {
      res.writeHead(200, { ...strictHeaders, 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<!doctype html><html><body><div id="root">SPA Shell</div></body></html>');
      return;
    }

    res.writeHead(404, {
      ...strictHeaders,
      'Content-Type': 'text/plain',
    });
    res.end('Not Found');
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve();
    });
  });

  const addr = server.address();
  if (!addr || typeof addr !== 'object') {
    throw new Error('Failed to bind clean-app fixture server.');
  }

  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    recordedRequests,
    clearRecordedRequests: () => {
      recordedRequests.length = 0;
    },
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => {
          resolve();
        });
      }),
  };
}
