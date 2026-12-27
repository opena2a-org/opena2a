import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['__tests__/**/*.test.ts'],
    environment: 'node',
    testTimeout: 10000,
    // Every test file starts with OPENA2A_HOME and the user home pointing at
    // empty scratch directories, whatever the file itself sets up.
    setupFiles: ['./__tests__/setup-home.ts'],
    // Tests in one file share the state files of its home, so run sequentially
    fileParallelism: false,
  },
});
