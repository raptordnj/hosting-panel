import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

const rootDir = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(rootDir, 'dist');

/**
 * Ensures web/dist/.gitkeep is always preserved after emptyOutDir wipes dist/,
 * keeping `go:embed all:dist` and `git status` clean across builds.
 */
function preserveGitkeepPlugin(): Plugin {
  return {
    name: 'preserve-dist-gitkeep',
    closeBundle() {
      fs.mkdirSync(distDir, { recursive: true });
      const gitkeepPath = path.join(distDir, '.gitkeep');
      if (!fs.existsSync(gitkeepPath)) {
        fs.writeFileSync(gitkeepPath, '');
      }
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), preserveGitkeepPlugin()],
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8080',
        changeOrigin: true,
      },
      '/healthz': {
        target: 'http://127.0.0.1:8080',
        changeOrigin: true,
      },
      '/readyz': {
        target: 'http://127.0.0.1:8080',
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
  },
});
