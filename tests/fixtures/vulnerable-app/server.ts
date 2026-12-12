import http from 'node:http';

export interface StartedFixtureServer {
  baseUrl: string;
  close: () => Promise<void>;
}

/**
 * Starts a deliberately vulnerable local HTTP fixture server with known
 * header, cookie, CORS, and leakage flaws for Phase 2+ tests.
 */
export async function startVulnerableApp(): Promise<StartedFixtureServer> {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');

    if (url.pathname === '/') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'X-Powered-By': 'Express/4.18.0',
        Server: 'nginx/1.24.0',
        'Set-Cookie': 'session_id=seeded_secret_cookie_999; Path=/',
      });
      res.end(`<!doctype html>
<html>
  <body>
    <h1>Vulnerable App</h1>
    <script>
      console.log('debug auth Bearer seeded_console_bearer_xyz123456789');
    </script>
  </body>
</html>`);
      return;
    }

    if (url.pathname === '/api/error') {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          error:
            'You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version',
          stack: 'Error: boom\n    at Object.handler (/app/src/routes.ts:42:11)',
        }),
      );
      return;
    }

    if (url.pathname === '/api/cors-bad') {
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Credentials': 'true',
      });
      res.end(JSON.stringify({ secret: false }));
      return;
    }

    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not Found');
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve();
    });
  });

  const addr = server.address();
  if (!addr || typeof addr !== 'object') {
    throw new Error('Failed to bind vulnerable-app fixture server.');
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
