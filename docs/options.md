# Option Reference

`withSecurityAudit(config, options?)` accepts a `SecurityAuditOptions` object.

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | `boolean` | `true` | Enables or disables the wrapper. Also bypassed when `SECURITY_AUDIT=false`, `PWDEBUG` is set, or `--ui` / `--debug` is passed. |
| `outputDir` | `string` | `'playwright-security-report'` | Output directory (relative to `playwright.config.*`) for generated reports. |
| `formats` | `Array<'html' \| 'json' \| 'sarif'>` | `['html', 'json']` | Report formats to emit. |
| `environment` | `'dev' \| 'prod-like'` | `'dev'` | `'dev'` downgrades local-only findings (such as HSTS on localhost) to `'info'`; `'prod-like'` keeps full severity. |
| `expectedAtEdge` | `string[]` | `[]` | Header names (case-insensitive) added by an upstream CDN/ingress so missing local headers are muted. |
| `failOnSeverity` | `'critical' \| 'high' \| 'medium' \| 'low' \| 'info' \| 'none'` | `'high'` | Minimum finding severity that exits non-zero. Set `'none'` for report-only mode. |
| `minConfidence` | `'high' \| 'medium' \| 'low'` | `'medium'` | Minimum finding confidence required to trigger gating failure. |
| `requireAuditRun` | `boolean` | `true` in CI, `false` locally | Fails the run if the `security-audit` teardown did not execute. |
| `wiring` | `'auto' \| 'manual'` | `'auto'` | `'auto'` wires `security-audit` onto leaf functional projects; `'manual'` uses your explicit `securityAuditProject()`. |
| `onTeardownConflict` | `'warn-skip' \| 'error'` | `'warn-skip'` | Behavior when a leaf functional project already has its own `teardown`. |
| `allowRemote` | `boolean` | `false` | Permits active checks against non-loopback origins listed in `allowedOrigins`. |
| `allowedOrigins` | `string[]` | `[]` | Explicit `http:`/`https:` origin allowlist required when `allowRemote: true` (for example `['http://app:8080']`). |
| `excludeRoutes` | `Array<string \| RegExp>` | `[]` | Route globs or regexes excluded from passive and active checks. |
| `mutationRoutes` | `Array<string \| RegExp>` | `[]` | Route globs or regexes explicitly opted in for non-`GET`/`HEAD` active replay. |
| `roles` | `RoleDefinition[]` | `[]` | `{ name, storageState, privilegeLevel }[]` for RBAC/IDOR matrix checks. |
| `timeoutMs` | `number` | `120000` | Timeout in milliseconds for the `security-audit` teardown test. |
| `rules` | `RulesOptions` | See below | Per-rule boolean overrides. |

## `rules` Defaults

- `passiveHeaders`: `true`
- `passiveCookies`: `true`
- `passiveLeakage`: `true`
- `authBoundary`: `true`
- `inputEncoding`: `true`
- `rbacMatrix`: `true` when `roles` is non-empty, otherwise `false`
- `clientIntegrity`: `false` (opt-in; requires `mutationRoutes` for non-GET form submissions)

## CLI Commands

### `playwright-security-kit gate`

Evaluates an existing `report.json` against severity and confidence thresholds:

```bash
npx playwright-security-kit gate \
  --report playwright-security-report/report.json \
  --fail-on high \
  --min-confidence medium
```

### `playwright-security-kit merge`

Merges sharded `report.json` files into deduplicated `report.json`, `report.sarif`, and `index.html`:

```bash
npx playwright-security-kit merge \
  --output-dir playwright-security-report \
  --formats json,html,sarif \
  shard-1/report.json shard-2/report.json
```
