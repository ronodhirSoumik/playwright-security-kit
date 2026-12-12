import { test } from '@playwright/test';

test('run security audit teardown', async () => {
  console.log('RAN: security-audit teardown (shard=' + (process.env.TEST_SHARD ?? 'none') + ')');
});
