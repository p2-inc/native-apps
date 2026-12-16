import { fileURLToPath } from 'node:url';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import vue from '@vitejs/plugin-vue';
import { defineConfig } from 'vite';

const src = (path: string) => fileURLToPath(new URL(path, import.meta.url));

// The demo builds the packages from source, so a change in packages/ shows up without a build.
export default defineConfig({
  // The Vue components are TSX with a `@jsxImportSource vue` pragma: Vite's own transform compiles them, not React's.
  plugins: [react({ exclude: /keycloak-web-vue-components/ }), vue(), tailwindcss()],
  resolve: {
    alias: {
      // The shadcn registry's components (shadcn.html), as an app's `@/` would hold them.
      '@': src('../registry/src'),
      '@p2-inc/keycloak-web-react': src('../packages/keycloak-web-react/src/index.ts'),
      '@p2-inc/keycloak-web-vue-components': src('../packages/keycloak-web-vue-components/src/index.ts'),
      '@p2-inc/keycloak-web-vue': src('../packages/keycloak-web-vue/src/index.ts'),
      '@p2-inc/keycloak-elements': src('../packages/keycloak-elements/src/index.ts'),
      '@p2-inc/keycloak-web': src('../packages/keycloak-web/src/index.ts'),
    },
  },
  server: { port: 5173, strictPort: true },
  build: {
    rollupOptions: { input: { main: src('index.html'), elements: src('elements.html'), shadcn: src('shadcn.html'), vue: src('vue.html'), callback: src('callback.html') } },
  },
});
