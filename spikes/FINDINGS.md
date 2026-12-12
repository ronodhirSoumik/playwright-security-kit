# Phase 0 Spike Findings

Date: 2026-12-12  
Environment: Windows 11, Node.js v24.11.1, npm 11.6.4, headless Microsoft Edge (`channel: 'msedge'`)

## Package Name Availability

- Checked `npm view playwright-security-kit` -> **404 Not Found** (`E404`).
- Conclusion: `playwright-security-kit` is currently available on npm.

---

## S1: Trace Ingestion Across Playwright Versions

Tested `@playwright/test` versions `1.60.0`, `1.63.0`, and `1.66.0` using both browser (`page.goto`, `fetch`, `console.log`/`console.error`) and `request` fixture (`request.post`) traffic across three trace settings:
- `full`: `trace: 'on'`
- `reduced`: `trace: { mode: 'on', snapshots: true, screenshots: false, sources: false }`
- `no-snapshots`: `trace: { mode: 'on', snapshots: false, screenshots: false, sources: false }`

### Observed Results

| Playwright Version | Trace Format Version (`context-options.version`) | `full` network / bodies / console | `reduced` network / bodies / console | `no-snapshots` network / console |
| --- | --- | --- | --- | --- |
| `1.60.0` | `8` | 3 entries, 100% req/resp bodies, 3 console | 3 entries, 100% req/resp bodies, 3 console | **0 network**, 3 console |
| `1.63.0` | `9` | 3 entries, 100% req/resp bodies, 3 console | 3 entries, 100% req/resp bodies, 3 console | **0 network**, 3 console |
| `1.66.0` | `10` | 3 entries, 100% req/resp bodies, 3 console | 3 entries, 100% req/resp bodies, 3 console | **0 network**, 3 console |

### Key Findings

1. **CRITICAL — `snapshots: false` breaks network capture.** Disabling `snapshots` drops all `resource-snapshot` entries (`*.network` is empty) in all three versions. The wrapper **must** keep `snapshots: true` and only disable `screenshots: false` and `sources: false` (which removes screenshots and `src/` files while keeping network snapshots, bodies, headers, cookies, and console events intact). Recorded in [001-trace-snapshots-required.md](../docs/decisions/001-trace-snapshots-required.md).
2. **Resource body references use `_file`, not `_sha1`.** In `*.network` `resource-snapshot` entries, `request.postData._file` and `response.content._file` store paths like `resources/<sha1>.json` (or `.html`). The parser should support `_file` (primary) and fallback `_sha1` if encountered.
3. **Both browser and `request` fixture traffic are captured.** `page` traffic appears in `1-trace.network`, and `request` fixture traffic appears in `0-trace.network` with `_apiRequestRef`.
4. **Headers and cookies are preserved.** `Authorization` request headers and `Set-Cookie` / `Cookie` headers are intact in `resource-snapshot`.
5. **Test attribution is reliable.** `context-options.title` contains `<file>:<line> › <test title>`, and `*.stacks` contains `files[0]` with the absolute spec path.
6. **Exit criterion:** **PASS** on all 3 Playwright versions (`1.60.0`, `1.63.0`, `1.66.0`). Trace-based capture is viable; no proxy-adapter phase is needed before Phase 1.

---

## S2: Teardown Wiring Matrix

Tested on `@playwright/test@1.66.0` with a config that has **no `projects` array** (synthesizing `{ name: 'default', teardown: 'security-audit' }`) plus `{ name: 'security-audit', testMatch: ['audit.spec.ts'], workers: 1 }`:

| Scenario | Observed Behavior | Notes |
| --- | --- | --- |
| No `projects` array | **PASS** | Synthesized `default` project ran functional tests, then `security-audit` ran once after them. |
| Failing functional test (`FAIL_B=1`) | **PASS** | Functional test failed, `security-audit` teardown still ran. |
| `--last-failed` | **PASS** | Only the previously failed test ran, and `security-audit` teardown still ran afterward. |
| `--only-changed` (isolated git repo) | **PASS** | Only the modified spec's tests ran, and `security-audit` teardown still ran afterward. |
| `--shard=1/2` and `--shard=2/2` | **PASS** | Each shard ran its slice of functional tests and ran `security-audit` teardown. |
| `--ui` | Observed `argv` contains `--ui` | Escape hatch can detect `--ui` / `--ui-*` in `process.argv`. |
| `--debug` | Observed `argv` contains `--debug` and `process.env.PWDEBUG === '1'` | Escape hatch detects both `--debug` and `PWDEBUG`. |
| `PWDEBUG=1` | Observed `process.env.PWDEBUG === '1'` | Escape hatch detects `PWDEBUG`. |

**Important implementation detail for Phase 1:** When a user config sets `testDir: './tests'`, the `security-audit` project must explicitly set `testDir` to the directory of the compiled `audit.spec.js` inside `dist/audit/`, otherwise Playwright resolves `testMatch` relative to the user's `testDir` and misses the audit spec.

---

## S3: SARIF 2.1.0 Validation

- Validated a representative SARIF 2.1.0 report (containing `tool.driver.rules` with `security-severity`, `tags`, `defaultConfiguration`, `results[]` with `physicalLocation` + `logicalLocations` + `partialFingerprints`) against the official `sarif-2.1.0.json` schema (`ajv` draft-04).
- **Schema validation:** **PASS**.
- **Platform constraint checks:** Verified presence of `physicalLocation.artifactLocation.uri`, `region.startLine`, `partialFingerprints`, and rule-level `properties['security-severity']` required by GitHub Code Scanning and GitLab SAST.
- **Note on live upload:** Live upload to GitHub Code Scanning and GitLab SAST was not executed locally because `gh`/GitLab tokens and CI workflows are not yet set up on this local repo; live upload verification will be exercised when CI is configured.

---

## S4: Canary Check on a Client-Rendered SPA

Tested canary `pwa7k2"><i data-pwa=pwa7k2>` (URL-encoded in `?q=`) against 5 local endpoints using headless Edge:

| Endpoint | Raw HTML Unencoded | DOM `[data-pwa="pwa7k2"]` | Token in `innerText` | Verdict |
| --- | --- | --- | --- | --- |
| `/spa-unsafe` (`setTimeout` + `innerHTML`) | `false` | `true` | `true` | **FINDING** |
| `/spa-safe` (`setTimeout` + `textContent`) | `false` | `false` | `true` | **CLEAN** |
| `/spa-ignored` (static shell) | `false` | `false` | `false` | **CLEAN** |
| `/ssr-unsafe` (raw HTML reflection) | `true` | `true` | `true` | **FINDING** |
| `/ssr-safe` (HTML-escaped) | `false` | `false` | `true` | **CLEAN** |

### Key Findings

- Browser-based canary verification detects delayed client-rendered `innerHTML` reflection (`/spa-unsafe`) that raw HTTP checks completely miss (`rawUnencoded: false`, `domElementInjected: true`).
- It cleanly distinguishes safe `textContent` rendering (`/spa-safe`) and unconsumed query parameters (`/spa-ignored`) without false positives.
- Because client-side frameworks often render asynchronously after `networkidle`, allowing a short post-load settle or waiting for DOM stability avoids missing async renders.
