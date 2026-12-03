import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

// The script-tag bundle (spec/22 D2): the elements, @p2-inc/keycloak-web and Lit in one file, as an
// ES module (dist/keycloak-elements.bundle.js) and as the global `KeycloakElements`
// (dist/keycloak-elements.iife.js). `tsc` builds the rest of dist/ first.
export default defineConfig({
  resolve: {
    alias: { '@p2-inc/keycloak-web': fileURLToPath(new URL('../keycloak-web/src/index.ts', import.meta.url)) },
  },
  build: {
    emptyOutDir: false,
    sourcemap: true,
    minify: true,
    lib: {
      entry: fileURLToPath(new URL('src/bundle.ts', import.meta.url)),
      name: 'KeycloakElements',
      formats: ['es', 'iife'],
      fileName: (format) => (format === 'es' ? 'keycloak-elements.bundle.js' : 'keycloak-elements.iife.js'),
    },
  },
});
