# playwright-security-kit

Turn your existing Playwright end-to-end suite into a zero-infrastructure security regression audit.

- **No proxy or Java/ZAP install:** Reads Playwright's own trace archives after functional tests finish.
- **Reuses your auth and browsers:** Works with any backend stack Playwright already tests.
- **Safe by default:** Loopback targets only, read-only (`GET`/`HEAD`) active checks, redirect refusal, and automatic evidence redaction.
- **Honest coverage:** Every report (`index.html`, `report.json`, `report.sarif`) lists endpoints verified and endpoints skipped with reasons.

---

## Quick Start

### 1. Install

```bash
npm install --save-dev playwright-security-kit
```

### 2. Wrap `playwright.config.ts`

```ts
import { defineConfig } from '@playwright/test';
import { withSecurityAudit } from 'playwright-security-kit';

export default withSecurityAudit(
  defineConfig({
    testDir: './tests',
    use: {
      baseURL: 'http://localhost:8080',
    },
  }),
  {
    environment: 'dev',
    failOnSeverity: 'high',
    formats: ['html', 'json', 'sarif'],
  },
);
```

### 3. Run your tests as usual

```bash
npx playwright test
```

After your functional tests complete, the `security-audit` teardown project runs automatically and writes:

- `playwright-security-report/index.html` — self-contained, filterable report
- `playwright-security-report/report.json` — machine-readable findings + coverage
- `playwright-security-report/report.sarif` — SARIF 2.1.0 for code scanning (when `'sarif'` is in `formats`)

> **Running in Docker / CI service networks?** If your app runs at a non-loopback hostname such as `http://app:8080`, set `allowRemote: true` and `allowedOrigins: ['http://app:8080']`.

---

## Documentation

- [Option Reference](docs/options.md)
- [GitHub Actions & Code Scanning](docs/ci/github-actions.md)
- [GitLab CI & SAST (report-then-gate)](docs/ci/gitlab-ci.md)
- [Azure DevOps](docs/ci/azure-devops.md)
- [Traces, Secrets & Safety Guard](docs/security-and-secrets.md)
- [Known Limits](docs/known-limits.md)
- [Changelog & Semver Policy](CHANGELOG.md)
