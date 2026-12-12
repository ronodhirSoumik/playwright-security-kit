# Decision 001: Keep `snapshots: true` in trace configuration

- **Date:** 2026-12-12
- **Status:** Accepted (from Phase 0 Spike S1)
- **Context:** The v2 plan (§4.1) proposed disabling `snapshots`, `screenshots`, and `sources` by default unless `clientIntegrity` is enabled, pending spike S1 verification.
- **Observation:** Across Playwright `1.60.0`, `1.63.0`, and `1.66.0`, setting `trace: { mode: 'on', snapshots: false, screenshots: false, sources: false }` results in **zero** `resource-snapshot` entries in `*.network` (no HTTP requests, headers, cookies, or bodies are recorded). Setting `snapshots: true, screenshots: false, sources: false` preserves 100% of network `resource-snapshot` entries, resource bodies, and console events while still omitting screenshots and source files.
- **Decision:** The config wrapper will configure tracing with `{ mode: 'on', snapshots: true, screenshots: false, sources: false }` (or preserve `snapshots: true` if user tracing is overridden) rather than `snapshots: false`.
