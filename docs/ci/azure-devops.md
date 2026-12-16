# Azure DevOps

Publish `playwright-security-report/report.sarif` as the `CodeAnalysisLogs` build artifact. To render findings in the Azure DevOps Pipelines UI, install Microsoft's **SARIF SAST Scans Tab** extension in your organization.

```yaml
steps:
  - script: npm ci
    displayName: Install dependencies
  - script: npx playwright test
    displayName: Run Playwright & security audit
  - task: PublishBuildArtifacts@1
    condition: always()
    inputs:
      PathtoPublish: playwright-security-report/report.sarif
      ArtifactName: CodeAnalysisLogs
```
