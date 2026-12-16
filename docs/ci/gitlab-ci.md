# GitLab CI & SAST

GitLab Ultimate ingests SARIF 2.1.0 reports, drops findings without a stable physical location, and only processes artifacts from jobs that exit `0`. Use the **report-then-gate** two-job pattern:

1. Configure `failOnSeverity: 'none'` and `formats: ['json', 'sarif', 'html']` in `playwright.config.ts`.
2. Run Playwright in the first job (exits `0` if functional tests pass, uploading `report.sarif` and `report.json`).
3. Enforce the security gate in a second job using `npx playwright-security-kit gate`.

```yaml
stages:
  - test
  - gate

e2e_security_audit:
  stage: test
  script:
    - npm ci
    - npx playwright test
  artifacts:
    when: always
    paths:
      - playwright-security-report/
    reports:
      sast: playwright-security-report/report.sarif

security_gate:
  stage: gate
  needs: [e2e_security_audit]
  script:
    - npx playwright-security-kit gate --report playwright-security-report/report.json --fail-on high --min-confidence medium
```
