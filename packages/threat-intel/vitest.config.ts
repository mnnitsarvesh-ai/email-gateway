import { defineConfig } from 'vitest/config';

// Unit suites only (no infrastructure): adapters over generated fixtures and an in-memory
// GuardedGetClient, normalization, the diff planner, the credential cipher, the repository over a
// fake SQL client and the cache over a fake Redis. Nothing reaches the network.
export default defineConfig({
  test: {
    include: ['src/**/*.test.ts'],
    testTimeout: 30_000,
  },
});
