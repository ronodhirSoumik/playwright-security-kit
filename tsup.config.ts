import { defineConfig } from 'tsup';

const sharedExternal = ['@playwright/test', 'playwright', 'playwright-core', 'yauzl', 'picomatch'];

export default defineConfig([
  {
    entry: {
      index: 'src/index.ts',
      'reporter/audit-reporter': 'src/reporter/audit-reporter.ts',
    },
    format: ['esm', 'cjs'],
    dts: true,
    sourcemap: true,
    clean: false,
    shims: true,
    target: 'node20',
    platform: 'node',
    external: sharedExternal,
  },
  {
    entry: {
      'audit/audit.spec': 'src/audit/audit.spec.ts',
    },
    format: ['esm'],
    dts: false,
    sourcemap: true,
    clean: false,
    shims: true,
    target: 'node20',
    platform: 'node',
    external: sharedExternal,
  },
  {
    entry: {
      'cli/index': 'src/cli/index.ts',
    },
    format: ['esm'],
    dts: false,
    sourcemap: true,
    clean: false,
    shims: true,
    target: 'node20',
    platform: 'node',
    external: sharedExternal,
  },
]);
