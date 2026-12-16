# Traces, Secrets & Safety Guard

## How Traces & Credentials Are Handled

- **Trace capture:** `withSecurityAudit()` enables Playwright tracing with `{ mode: 'on', snapshots: true, screenshots: false, sources: false }` on functional projects. Playwright writes trace archives containing HTTP headers (including `Authorization` and `Cookie`) and bodies.
- **Trace cleanup:** After the audit finishes, `AuditReporter` deletes any `trace.zip` that your original `use.trace` mode (`'off'`, `'retain-on-failure'`, `'on-first-retry'`, etc.) would not have kept.
- **Keep `test-results/` private:** Never publish `test-results/` or raw Playwright traces as public CI artifacts, because Playwright traces themselves contain session cookies and tokens.
- **Evidence redaction:** All finding evidence strings pass through `redactEvidence()` before reaching `report.json`, `report.sarif`, `index.html`, or logs. `Authorization`, `Cookie`, `Set-Cookie` values, `Bearer` tokens, JWTs, AWS/GitHub/Stripe keys, and private keys are replaced with `[REDACTED]`.

## Safety Guard Guarantees

Every active HTTP request and headless browser navigation passes `SafetyGuard`:

1. **Origin allowlist:** Only loopback (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`) is allowed by default. Non-loopback targets (such as Docker Compose service names `http://app:8080`) require `allowRemote: true` and `allowedOrigins`.
2. **DNS loopback check:** Hostnames are resolved and every returned IP must be loopback, preventing DNS rebinding.
3. **No redirects followed:** Active HTTP requests set `maxRedirects: 0` and browser checks abort redirected requests (`redirectedFrom() !== null`).
4. **Read-only by default:** Only `GET` and `HEAD` are replayed unless a route explicitly matches `mutationRoutes`. Built-in destructive paths (`/logout`, `/signout`, `/delete`, `/billing`, `/charge`, `/payment`, `/checkout`, `/send-email`) and `excludeRoutes` are blocked.
5. **Bounded load:** Concurrency is capped (default 4) with per-endpoint rate limits and 5-second per-request timeouts.
