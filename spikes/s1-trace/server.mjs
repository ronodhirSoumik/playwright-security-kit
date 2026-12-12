import http from 'node:http';

export function startServer(port = 0) {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');

      if (url.pathname === '/app') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Set-Cookie': 'session_id=secret_cookie_123; Path=/; HttpOnly',
          'X-Powered-By': 'SpikeServer/1.0',
        });
        res.end(`<!doctype html>
<html>
  <body>
    <h1>Spike App</h1>
    <script>
      console.log('app boot token=console_secret_xyz');
      console.error('TypeError: debug stack trace at app.js:12:3');
      window.runFetch = async () => {
        const r = await fetch('/api/echo', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Authorization': 'Bearer bearer_secret_abc',
          },
          body: JSON.stringify({ hello: 'world', nested: { n: 42 } }),
        });
        return r.json();
      };
    </script>
  </body>
</html>`);
        return;
      }

      if (url.pathname === '/api/echo') {
        res.writeHead(200, {
          'Content-Type': 'application/json',
          'X-Custom-Resp': 'echo-ok',
        });
        res.end(
          JSON.stringify({
            receivedAuth: req.headers['authorization'] ?? null,
            receivedBody: body,
            leak: 'stack trace simulated',
          }),
        );
        return;
      }

      if (url.pathname === '/api/profile') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ user: 'alice', role: 'admin' }));
        return;
      }

      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not found');
    });
  });

  return new Promise((resolve) => {
    server.listen(port, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, port: typeof addr === 'object' && addr ? addr.port : port });
    });
  });
}
