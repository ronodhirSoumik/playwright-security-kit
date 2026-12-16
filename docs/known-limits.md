# Known Limits

- **Test-driven coverage:** `playwright-security-kit` only audits origins and endpoints exercised by your Playwright functional suite. It is a regression check for application-controlled behavior, not a replacement for production DAST or manual penetration testing.
- **Environment visibility:** Local dev servers often omit headers added by a CDN or ingress in production (such as HSTS or CSP). Use `environment: 'dev'` (default) and `expectedAtEdge` to avoid false positives.
- **Playwright versions & traces:** Verified on Playwright `1.63.0` and `1.66.0` (and trace format versions `8`, `9`, `10` covering `1.60.0+`). Unknown trace format versions fail closed with `UnsupportedTraceVersionError`.
- **Chromium focus:** Active browser reflection checks use headless Chromium (or configured `use.channel`, such as `msedge`). Firefox and WebKit trace quirks outside Chromium have not been validated.
- **Teardown conflicts:** Playwright does not allow multiple `teardown` targets on a single project or chaining teardowns onto a teardown project. If a leaf project already defines `teardown`, use `wiring: 'manual'` with `securityAuditProject()` or `onTeardownConflict: 'warn-skip'`.
- **SPA catch-all servers:** Unauthenticated checks against SPA fallback servers that return HTTP 200 HTML shells for every path are reported as `info` / `low` confidence (`PSA-AUTH-INCONCLUSIVE`) rather than high-confidence findings.
