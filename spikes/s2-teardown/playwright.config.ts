import { defineConfig } from '@playwright/test';

if (process.env.LOG_ARGV === '1') {
  console.log('CONFIG_EVAL:', JSON.stringify({ argv: process.argv, PWDEBUG: process.env.PWDEBUG ?? null }));
}

const raw = defineConfig({
  testDir: '.',
  testMatch: ['func-*.spec.ts'],
  use: {
    channel: 'msedge',
    headless: true,
    trace: { mode: 'on', snapshots: true, screenshots: false, sources: false },
  },
});

// Simulate wrapping a config with NO `projects` array
function simulateWrapNoProjects(cfg: ReturnType<typeof defineConfig>) {
  const { projects, ...rest } = cfg;
  const synthesizedDefault = {
    name: 'default',
    teardown: 'security-audit',
  };
  return {
    ...rest,
    projects: [
      ...(projects ?? [synthesizedDefault]),
      {
        name: 'security-audit',
        testMatch: ['audit.spec.ts'],
        use: { ...rest.use, trace: 'off' as const, proxy: undefined },
        workers: 1,
      },
    ],
  };
}

export default simulateWrapNoProjects(raw);
