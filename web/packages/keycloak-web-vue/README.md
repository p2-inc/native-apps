# @p2-inc/keycloak-web-vue

Reactive Keycloak auth state for Vue 3 apps, on [`@p2-inc/keycloak-web`](https://www.npmjs.com/package/@p2-inc/keycloak-web): a plugin that restores the session and a `useKeycloak()` composable that follows sign-in, refresh and sign-out in every tab. No UI components: render the screens with [`@p2-inc/keycloak-web-vue-components`](https://www.npmjs.com/package/@p2-inc/keycloak-web-vue-components) (Vue components on this plugin, which also re-exports `createKeycloak`, `provideKeycloak` and `useKeycloak`, so an app using it imports from there alone), [`@p2-inc/keycloak-elements`](https://www.npmjs.com/package/@p2-inc/keycloak-elements) (web components) or your own components on `LoginController`.

## Install

```bash
npm install @p2-inc/keycloak-web @p2-inc/keycloak-web-vue
```

## Set up

```ts
import { createApp } from 'vue';
import { KeycloakWeb } from '@p2-inc/keycloak-web';
import { createKeycloak } from '@p2-inc/keycloak-web-vue';
import App from './App.vue';

const kc = KeycloakWeb.configure({ issuer: 'https://auth.example.com/realms/acme', clientId: 'web' });

createApp(App).use(createKeycloak(kc)).mount('#app');
```

The plugin restores the stored session once (and finishes a full-page browser fallback that returned to this page). Options: `restore: false` when something else already restored it, `onRestored(credentials)` for the outcome, and `strings` to replace some of the default strings the Vue components show. To scope an instance to part of the app instead, call `provideKeycloak(kc, options?)` in a parent component's `setup`.

## Use the state

```vue
<script setup lang="ts">
import { useKeycloak } from '@p2-inc/keycloak-web-vue';

const { isAuthenticated, restoring, user, signOut } = useKeycloak();
</script>

<template>
  <p v-if="restoring">Loading…</p>
  <p v-else-if="isAuthenticated">
    Signed in as {{ user?.preferred_username }}
    <button @click="signOut()">Sign out</button>
  </p>
  <p v-else>Signed out</p>
</template>
```

`useKeycloak()` returns `kc` (the `KeycloakWeb` instance), `signOut()`, `strings` (the defaults with the plugin's `strings` applied), and read-only refs: `isAuthenticated`, `restoring` (`true` until the stored session has been restored or found gone), `user` (the unverified ID token claims, for display) and `credentials`. It throws when neither the plugin nor `provideKeycloak` is above the component. Call APIs with `kc.fetch(...)`, which adds the access token (and DPoP proof) and refreshes it as needed.

## With the web components

`@p2-inc/keycloak-elements` renders sign-in, step-up and the account widgets as custom elements. Tell Vue they are custom elements, in `vite.config.ts`:

```ts
import vue from '@vitejs/plugin-vue';

export default {
  plugins: [vue({ template: { compilerOptions: { isCustomElement: (tag) => tag.startsWith('kc-') } } })],
};
```

Connect the elements to the same instance, and let the plugin skip its own restore since `configure` restores the session:

```ts
import { configure } from '@p2-inc/keycloak-elements';

configure(kc);
createApp(App).use(createKeycloak(kc, { restore: false })).mount('#app');
```

```vue
<script setup lang="ts">
import { useKeycloak } from '@p2-inc/keycloak-web-vue';

const { isAuthenticated, user } = useKeycloak();
</script>

<template>
  <kc-sign-in v-if="!isAuthenticated" heading="Sign in to Acme"></kc-sign-in>
  <template v-else>
    <p>Hello {{ user?.given_name }}</p>
    <kc-profile></kc-profile>
  </template>
</template>
```

With `restore: false`, `restoring` is `false` from the start; listen for the `kc-restored` event on `document` if you need to know when `configure` finished restoring.

Guide: [docs/web-integration.md](https://github.com/p2-inc/native-apps/blob/main/docs/web-integration.md). Apache-2.0.
