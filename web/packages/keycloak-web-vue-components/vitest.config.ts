import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const src = (path: string) => fileURLToPath(new URL(path, import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      '@p2-inc/keycloak-web-vue': src('../keycloak-web-vue/src/index.ts'),
      '@p2-inc/keycloak-web-react': src('../keycloak-web-react/src/index.ts'),
      '@p2-inc/keycloak-web': src('../keycloak-web/src/index.ts'),
    },
  },
  test: {
    include: ['test/**/*.test.{ts,tsx}'],
    environment: 'jsdom',
  },
});
