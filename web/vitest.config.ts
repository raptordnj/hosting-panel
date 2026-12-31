import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

const rootDir = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  plugins: [react()],
  server: {
    fs: {
      allow: [rootDir, path.resolve(rootDir, '../addons/docker-apps/ui')],
    },
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/setupTests.ts'],
    css: false,
    testTimeout: 15000,
    poolOptions: {
      forks: {
        maxForks: 2,
      },
    },
    restoreMocks: true,
    clearMocks: true,
  },
});
