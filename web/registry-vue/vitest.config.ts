import { fileURLToPath } from 'node:url';
import { relative } from 'node:path';
import react from '@vitejs/plugin-react';
import vue from '@vitejs/plugin-vue';
import { defineConfig, type Plugin } from 'vitest/config';

const src = (path: string) => fileURLToPath(new URL(path, import.meta.url));
const reactRegistry = src('../registry/src');

/**
 * `@/` is the app's source root in both registries' components: inside the React registry (loaded by
 * the markup parity test) it is that registry's `src`, everywhere else this one's.
 */
function registryRoots(): Plugin {
  return {
    name: 'registry-roots',
    enforce: 'pre',
    async resolveId(source, importer) {
      if (!source.startsWith('@/')) return null;
      const inReact = importer !== undefined && !relative(reactRegistry, importer).startsWith('..');
      return this.resolve(`${inReact ? reactRegistry : src('./src')}/${source.slice(2)}`, importer, { skipSelf: true });
    },
  };
}

export default defineConfig({
  // Vue SFCs, and the React registry's TSX through React's transform.
  plugins: [registryRoots(), vue(), react({ include: /registry\/src\/.*\.tsx$/ })],
  resolve: {
    alias: {
      '@p2-inc/keycloak-web-vue-components': src('../packages/keycloak-web-vue-components/src/index.ts'),
      '@p2-inc/keycloak-web-vue': src('../packages/keycloak-web-vue/src/index.ts'),
      '@p2-inc/keycloak-web-react': src('../packages/keycloak-web-react/src/index.ts'),
      '@p2-inc/keycloak-web': src('../packages/keycloak-web/src/index.ts'),
    },
  },
  test: {
    include: ['test/**/*.test.ts'],
    environment: 'jsdom',
  },
});
