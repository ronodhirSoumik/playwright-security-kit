import http from 'node:http';

export interface RecordedRequest {
  method: string;
  url: string;
  headers: Record<string, string | string[] | undefined>;
}

export interface StartedFixtureServer {
  baseUrl: string;
  recordedRequests: RecordedRequest[];
  clearRecordedRequests: () => void;
  close: () => Promise<void>;
}

/**
 * Starts a deliberately vulnerable local HTTP fixture server with known
 * header, cookie, leakage, unauthenticated boundary, and reflected-encoding flaws,
 * while recording every incoming request for safety assertions.
 */
export async function startVulnerableApp(): Promise<StartedFixtureServer> {
  const recordedRequests: RecordedRequest[] = [];

  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    recordedRequests.push({
      method: (req.method ?? 'GET').toUpperCase(),
      url: url.pathname + url.search,
      headers: req.headers,
    });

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

    if (url.pathname === '/api/private-profile') {
      // Deliberately missing auth check! Returns identical user data without credentials.
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ user: 'alice', email: 'alice@example.com', role: 'admin' }));
      return;
    }

    if (url.pathname === '/api/protected') {
      if (req.headers['authorization'] !== 'Bearer valid_token') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Unauthorized' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, secret: 'protected-data' }));
      return;
    }

    if (url.pathname === '/public') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ public: true }));
      return;
    }

    if (url.pathname === '/search') {
      const q = url.searchParams.get('q') ?? '';
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html><html><body><p>Results for: ${q}</p></body></html>`);
      return;
    }

    if (url.pathname === '/spa-xss') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html><html><body><div id="app">Loading</div><script>
        setTimeout(() => {
          const q = new URLSearchParams(location.search).get('q') || '';
          document.getElementById('app').innerHTML = 'Query: ' + q;
        }, 20);
      </script></body></html>`);
      return;
    }

    if (url.pathname === '/spa-catchall') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<!doctype html><html><body><div id="root">SPA Shell</div></body></html>');
      return;
    }

    if (url.pathname === '/api/mutate' && req.method === 'POST') {
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ created: true }));
      return;
    }

    if (url.pathname === '/redirect-out') {
      res.writeHead(302, { Location: 'https://external.example.com/evil' });
      res.end();
      return;
    }

    if (url.pathname === '/logout') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('logged out');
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
