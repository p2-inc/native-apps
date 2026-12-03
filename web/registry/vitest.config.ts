import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const src = (path: string) => fileURLToPath(new URL(path, import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      '@p2-inc/keycloak-web-react': src('../packages/keycloak-web-react/src/index.ts'),
      '@p2-inc/keycloak-web': src('../packages/keycloak-web/src/index.ts'),
      '@': src('./src'),
    },
  },
  test: {
    include: ['test/**/*.test.tsx'],
    environment: 'jsdom',
  },
});
