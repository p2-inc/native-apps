import { fileURLToPath } from 'node:url';
import tailwindcss from '@tailwindcss/vite';
import vue from '@vitejs/plugin-vue';
import { defineConfig } from 'vite';

const src = (path: string) => fileURLToPath(new URL(path, import.meta.url));

// Only for `shadcn-vue add` (it reads the aliases); the tests use vitest.config.ts and the preview page lives in ../demo (shadcn-vue.html).
export default defineConfig({
  plugins: [vue(), tailwindcss()],
  resolve: {
    alias: {
      '@': src('./src'),
      '@p2-inc/keycloak-web-vue-components': src('../packages/keycloak-web-vue-components/src/index.ts'),
      '@p2-inc/keycloak-web-vue': src('../packages/keycloak-web-vue/src/index.ts'),
      '@p2-inc/keycloak-web': src('../packages/keycloak-web/src/index.ts'),
    },
  },
});
