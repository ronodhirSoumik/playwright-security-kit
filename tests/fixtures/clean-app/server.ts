import http from 'node:http';
import type { StartedFixtureServer } from '../vulnerable-app/server.js';

/**
 * Starts a hardened local HTTP fixture server that must produce zero findings above `info`.
 */
export async function startCleanApp(): Promise<StartedFixtureServer> {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const securityHeaders = {
      'Content-Security-Policy': "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
    };

    if (url.pathname === '/') {
      res.writeHead(200, {
        ...securityHeaders,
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
        ...securityHeaders,
        'Content-Type': 'application/json',
      });
      res.end(JSON.stringify({ ok: true, items: ['a', 'b'] }));
      return;
    }

    res.writeHead(404, {
      ...securityHeaders,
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
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => {
          resolve();
        });
      }),
  };
}
