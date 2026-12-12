import { defineConfig } from '@playwright/test';

const modeEnv = process.env.TRACE_MODE ?? 'full';
const trace =
  modeEnv === 'no-snapshots'
    ? { mode: 'on' as const, snapshots: false, screenshots: false, sources: false }
    : modeEnv === 'reduced'
      ? { mode: 'on' as const, snapshots: true, screenshots: false, sources: false }
      : 'on';

export default defineConfig({
  testDir: '.',
  testMatch: 'sample.spec.ts',
  outputDir: `./test-results-${modeEnv}`,
  use: {
    channel: 'msedge',
    headless: true,
    trace,
  },
});
