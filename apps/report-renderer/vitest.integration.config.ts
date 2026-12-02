import swc from 'unplugin-swc';
import { defineConfig } from 'vitest/config';

// Integration suite of the report renderer (step AI-7b §8): the BUILT service (dist/main.js,
// built by the test:integration script) as a child process with a scrubbed environment, a random
// token and an ephemeral port, rendering with the real Chromium headless shell of playwright-core
// 1.64.1 from the host Playwright cache. No .env is loaded: the renderer holds none of its keys.
export default defineConfig({
  plugins: [swc.vite({ module: { type: 'es6' } })],
  test: {
    include: ['integration/**/*.test.ts'],
    fileParallelism: false,
    testTimeout: 120_000,
    hookTimeout: 60_000,
  },
});
