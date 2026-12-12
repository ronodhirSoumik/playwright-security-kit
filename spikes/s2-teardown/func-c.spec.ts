import { test, expect } from '@playwright/test';

test('passing functional test C', async () => {
  console.log('RAN: functional C');
  expect(2).toBe(2);
});
