# Vue, Angular, Svelte and other frameworks

[Index](README.md) · [Web integration](web-integration.md) · [Plan and decisions (spec/22)](../spec/22-web-sdk.md)

The React components are one way to use the web SDK. In any other framework, use the web components of `@p2-inc/keycloak-elements` for the screens (sign-in, sign-up, step-up, the account widgets) and keep the auth state in your framework's own reactivity. This page shows the few lines each framework needs. Client settings, sign-up, step-up and tokens are the same as in the [web integration guide](web-integration.md).

```bash
npm install @p2-inc/keycloak-web @p2-inc/keycloak-elements
```

## What every framework needs

Three things, whatever the framework:

1. **Configure once, at startup.** `configure()` creates the `KeycloakWeb` instance, connects every element on the page to it, restores the stored session, adds the default theme and a step-up dialog for `kc.fetch`, and defines the elements. Call it in your entry file, before the first element renders.
2. **Tell the template compiler that `kc-*` tags are custom elements** where it asks (Vue, Angular). Svelte and plain JSX need nothing.
3. **Bind objects as properties and listen to DOM events.** Strings go in attributes (`heading`, `acr-values`, `max-age`); objects such as `parameters` and `strings` are properties. Results arrive as DOM events: `kc-result` from the login elements, `kc-saved` from `<kc-profile>`, `kc-changed` from `<kc-credentials>` and `<kc-sessions>`, `kc-switched` from `<kc-organization-switcher>`, each with the outcome in `event.detail`.

For the auth state, the SDK has no framework-specific store; subscribe to the credentials manager and copy its snapshot into your framework's state:

```ts
// auth.ts
import { idTokenClaims, type Credentials } from '@p2-inc/keycloak-web';
import { configure } from '@p2-inc/keycloak-elements';

export const kc = configure({ issuer: 'https://auth.example.com/realms/acme', clientId: 'acme-web' });

/** Calls `listener` now and on every sign-in, refresh and sign-out, in this tab and the others. */
export function onAuthChange(listener: (credentials: Credentials | undefined) => void): () => void {
  listener(kc.credentialsManager().snapshot);
  return kc.credentialsManager().subscribe(listener);
}

export const userOf = (credentials: Credentials | undefined) => (credentials ? idTokenClaims(credentials) : undefined);
```

`configure()` restores the session in the background; `document` receives a `kc-restored` event when that is done. Until then `<kc-signed-in>` and `<kc-signed-out>` both stay hidden, so the page does not flash the sign-in form for a user who is signed in. Sign out with `await kc.signOut()`; call APIs with `kc.fetch(url)`, which adds the DPoP-bound token and steps up when the API asks for it.

## Vue

Declare the custom elements in the Vue plugin's compiler options:

```ts
// vite.config.ts
import vue from '@vitejs/plugin-vue';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [vue({ template: { compilerOptions: { isCustomElement: (tag) => tag.startsWith('kc-') } } })],
});
```

Then use the elements like any tag. `@kc-result` listens to the `kc-result` event, and `.prop` sets `parameters` as a property:

```vue
<script setup lang="ts">
import { onScopeDispose, shallowRef, computed } from 'vue';
import type { LoginResult } from '@p2-inc/keycloak-web';
import { kc, onAuthChange, userOf } from './auth';

const credentials = shallowRef(kc.credentialsManager().snapshot);
onScopeDispose(onAuthChange((c) => (credentials.value = c)));
const user = computed(() => userOf(credentials.value));

const parameters = { scope: 'openid profile email' };
function onResult(event: CustomEvent<LoginResult>) {
  if (event.detail.kind === 'failed') console.error(event.detail.error);
}
</script>

<template>
  <div v-if="user">
    <p>Signed in as {{ user.preferred_username }}</p>
    <button @click="kc.signOut()">Sign out</button>
    <kc-profile />
    <kc-credentials />
  </div>
  <kc-sign-in v-else heading="Sign in to Acme" :parameters.prop="parameters" @kc-result="onResult" />
</template>
```

Instead of the `shallowRef` above, `@p2-inc/keycloak-web-vue` gives every component the auth state: `app.use(createKeycloak(kc))`, then `const { isAuthenticated, user, signOut } = useKeycloak()` with reactive refs ([README](../web/packages/keycloak-web-vue/README.md)).

For Vue components instead of custom elements, `@p2-inc/keycloak-web-vue-components` has `<SignIn>`, `<StepUp>`, `<RequiredAction>`, `<StepUpBoundary>` and the account widgets as native Vue components on that plugin, with props, events and slots ([README](../web/packages/keycloak-web-vue-components/README.md)). It re-exports the plugin's `createKeycloak`, `provideKeycloak` and `useKeycloak`, so one import covers both. They render the same markup as the elements, so `@p2-inc/keycloak-elements/theme.css` styles both; no `isCustomElement` setting is needed for them.

On [shadcn-vue](https://www.shadcn-vue.com), install styled copies of those components into your app instead, from the shadcn-vue registry: `npx shadcn-vue@latest add https://raw.githubusercontent.com/p2-inc/native-apps/main/web/registry-vue/public/r/keycloak-sign-in.json` (and `keycloak-account.json` for the account widgets). See [its README](../web/registry-vue/README.md) and [With shadcn-vue](web-integration.md#with-shadcn-vue).

In a Nuxt app, render the elements or the Vue components on the client only (`<ClientOnly>`, or a `.client.vue` component), and call `configure()` (or create the instance and install `createKeycloak`) in a client plugin (`plugins/keycloak.client.ts`): the SDK needs `window`, IndexedDB and WebCrypto.

## Angular

Allow custom elements in the components that use them, and configure in `main.ts` (or a service, as below):

```ts
// auth.service.ts
import { Injectable, signal, computed } from '@angular/core';
import { idTokenClaims } from '@p2-inc/keycloak-web';
import { configure } from '@p2-inc/keycloak-elements';

@Injectable({ providedIn: 'root' })
export class AuthService {
  readonly kc = configure({ issuer: 'https://auth.example.com/realms/acme', clientId: 'acme-web' });
  readonly credentials = signal(this.kc.credentialsManager().snapshot);
  readonly user = computed(() => {
    const c = this.credentials();
    return c ? idTokenClaims(c) : undefined;
  });

  constructor() {
    this.kc.credentialsManager().subscribe((c) => this.credentials.set(c));
  }
}
```

```ts
// sign-in.component.ts
import { Component, CUSTOM_ELEMENTS_SCHEMA, inject } from '@angular/core';
import type { LoginResult } from '@p2-inc/keycloak-web';
import { AuthService } from './auth.service';

@Component({
  selector: 'app-sign-in',
  schemas: [CUSTOM_ELEMENTS_SCHEMA],
  template: `
    @if (auth.user(); as user) {
      <p>Signed in as {{ user['preferred_username'] }}</p>
      <kc-credentials></kc-credentials>
    } @else {
      <kc-sign-in heading="Sign in to Acme" [parameters]="parameters" (kc-result)="onResult($event)"></kc-sign-in>
    }
  `,
})
export class SignInComponent {
  readonly auth = inject(AuthService);
  readonly parameters = { scope: 'openid profile email' };
  onResult(event: Event) {
    const result = (event as CustomEvent<LoginResult>).detail;
    if (result.kind === 'failed') console.error(result.error);
  }
}
```

Angular binds `[parameters]` to the element's property, and `(kc-result)` to the DOM event. With server-side rendering, inject the service only in the browser (`afterNextRender`, or `isPlatformBrowser`), because the SDK needs IndexedDB and WebCrypto.

## Svelte

Svelte needs no configuration: it sets `parameters={…}` as a property when the element has one, and `onkc-result` listens to the `kc-result` event (Svelte 5).

```svelte
<script lang="ts">
  import type { LoginResult } from '@p2-inc/keycloak-web';
  import { kc, onAuthChange, userOf } from './auth';

  let credentials = $state(kc.credentialsManager().snapshot);
  $effect(() => onAuthChange((c) => (credentials = c)));
  const user = $derived(userOf(credentials));

  const parameters = { scope: 'openid profile email' };
  function onResult(event: CustomEvent<LoginResult>) {
    if (event.detail.kind === 'failed') console.error(event.detail.error);
  }
</script>

{#if user}
  <p>Signed in as {user.preferred_username}</p>
  <button onclick={() => kc.signOut()}>Sign out</button>
  <kc-credentials></kc-credentials>
{:else}
  <kc-sign-in heading="Sign in to Acme" {parameters} onkc-result={onResult}></kc-sign-in>
{/if}
```

In SvelteKit, import `./auth` from the browser only: in `onMount`, or in a route with `export const ssr = false`.

## Server-rendered apps

The SDK keeps the session in the browser (tokens in memory, the refresh token in IndexedDB), so a server render (Next.js, Nuxt, SvelteKit, Angular SSR, Remix) does not know who is signed in, and the server cannot call APIs for the user. Render the sign-in and account screens on the client as shown above, and call APIs from the browser with `kc.fetch`. A session the server can read is planned: a Keycloak session cookie as a client option ([spec/22 phase 6](../spec/22-web-sdk.md#3-phases)) and a backend-for-frontend adapter after it.

## Without a framework or a build step

Load the script-tag bundle (the elements, the SDK and Lit in one file) and use the global `KeycloakElements`; see [Web components](web-integration.md#web-components) in the guide.
