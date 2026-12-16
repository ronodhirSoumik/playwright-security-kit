# GitHub Actions & Code Scanning

`playwright-security-kit` generates SARIF 2.1.0 (`report.sarif`) with physical file/line locations anchored to the originating Playwright test file (falling back to `playwright.config.*`), logical endpoint locations, `partialFingerprints`, and rule-level `security-severity` scores.

```yaml
name: E2E & Security Audit

on: [push, pull_request]

jobs:
  e2e-security:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm ci
      - run: npx playwright install --with-deps chromium
      - run: npx playwright test
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: playwright-security-report/report.sarif
```
