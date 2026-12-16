# Changelog

All notable changes to `playwright-security-kit` are documented in this file.

## Semver & Breaking-Change Policy

`playwright-security-kit` follows [Semantic Versioning 2.0.0](https://semver.org/):

- **Major (`X.0.0`)**: Breaking API or option changes, **any change to default rule severities, default confidence levels, or default gating behavior**, or dropping support for a previously supported Playwright version.
- **Minor (`0.X.0`)**: New verification rules (opt-in or non-breaking), new report formats, CLI flags, or widening supported Playwright versions.
- **Patch (`0.0.X`)**: Bug fixes, false-positive reductions, documentation updates, and dependency patches.

---

## [0.1.0] - 2026-12-16

### Added

- **Lifecycle integration**: `withSecurityAudit()` and `securityAuditProject()` with automatic teardown wiring, config shape detection, conflict policies (`warn-skip` / `error`), collision checks, and debug/opt-out escape hatches (`--ui`, `--debug`, `PWDEBUG`, `SECURITY_AUDIT=false`).
- **Trace-based capture**: Streaming Playwright trace archive reader (`TraceCaptureSource`) with fail-closed format version guard (versions 8, 9, 10), 256 KB body caps, console capture, DOM form snapshot extraction, and route/auth normalization.
- **Safety Guard**: Loopback and explicit `allowedOrigins` enforcement, DNS loopback verification, redirect refusal (`maxRedirects: 0`), default `GET`/`HEAD` policy with `mutationRoutes` opt-in, destructive route exclusions, rate caps, and bounded concurrency.
- **Passive rules**: `passive-headers`, `passive-cookies`, and `passive-leakage` with `environment` (`dev` / `prod-like`) and `expectedAtEdge` tuning plus automatic evidence redaction.
- **Active rules**: `auth-boundary` (unauthenticated boundary decision table), `input-encoding` (benign browser canary check for SSR and client-rendered SPAs), `rbac-matrix` (vertical and horizontal role checks), and opt-in `client-integrity` (DOM form constraints vs server validation).
- **Reporting & CLI**: Self-contained HTML (`index.html`), JSON (`report.json`), and SARIF 2.1.0 (`report.sarif`) with coverage metadata, plus `playwright-security-kit gate` and `merge` CLI commands.
