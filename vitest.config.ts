import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    testTimeout: 30000,
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      exclude: ['src/audit/audit.spec.ts', 'src/types.ts'],
      thresholds: {
        lines: 80,
      },
    },
  },
});
