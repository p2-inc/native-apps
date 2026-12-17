import { relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import vue from '@vitejs/plugin-vue';
import { defineConfig, type Plugin } from 'vite';

const src = (path: string) => fileURLToPath(new URL(path, import.meta.url));
const vueRegistry = src('../registry-vue/src');
const vuePage = [src('src/shadcn-vue.ts'), src('src/ShadcnVueApp.vue')];

/**
 * `@/` is the app's source root in the registries' components, as an app's `@/` would hold them: the
 * shadcn/ui registry's (shadcn.html), or the shadcn-vue registry's for its components and its page
 * (shadcn-vue.html).
 */
function registryRoots(): Plugin {
  return {
    name: 'registry-roots',
    enforce: 'pre',
    async resolveId(source, importer) {
      if (!source.startsWith('@/')) return null;
      const file = importer?.split('?')[0];
      const inVue = file !== undefined && (!relative(vueRegistry, file).startsWith('..') || vuePage.includes(file));
      return this.resolve(`${inVue ? vueRegistry : src('../registry/src')}/${source.slice(2)}`, importer, { skipSelf: true });
    },
  };
}

// The demo builds the packages from source, so a change in packages/ shows up without a build.
export default defineConfig({
  // The Vue components are TSX with a `@jsxImportSource vue` pragma: Vite's own transform compiles them, not React's.
  plugins: [registryRoots(), react({ exclude: /keycloak-web-vue-components/ }), vue(), tailwindcss()],
  resolve: {
    alias: {
      '@p2-inc/keycloak-web-react': src('../packages/keycloak-web-react/src/index.ts'),
      '@p2-inc/keycloak-web-vue-components': src('../packages/keycloak-web-vue-components/src/index.ts'),
      '@p2-inc/keycloak-web-vue': src('../packages/keycloak-web-vue/src/index.ts'),
      '@p2-inc/keycloak-elements': src('../packages/keycloak-elements/src/index.ts'),
      '@p2-inc/keycloak-web': src('../packages/keycloak-web/src/index.ts'),
    },
  },
  server: { port: 5173, strictPort: true },
  build: {
    rollupOptions: {
      input: {
        main: src('index.html'),
        elements: src('elements.html'),
        shadcn: src('shadcn.html'),
        shadcnVue: src('shadcn-vue.html'),
        vue: src('vue.html'),
        callback: src('callback.html'),
      },
    },
  },
});
