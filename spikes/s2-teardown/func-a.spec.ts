import { test, expect } from '@playwright/test';

test('passing functional test A', async () => {
  console.log('RAN: functional A');
  expect(1).toBe(1);
});

test('conditional failing functional test B', async () => {
  console.log('RAN: functional B');
  if (process.env.FAIL_B === '1') {
    expect(1).toBe(2);
  }
  expect(1).toBe(1);
});
