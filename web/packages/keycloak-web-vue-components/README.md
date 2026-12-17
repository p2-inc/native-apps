# @p2-inc/keycloak-web-vue-components

Unstyled Vue 3 components and composables for signing users in to Keycloak without a redirect, on [`@p2-inc/keycloak-web`](https://www.npmjs.com/package/@p2-inc/keycloak-web) and [`@p2-inc/keycloak-web-vue`](https://www.npmjs.com/package/@p2-inc/keycloak-web-vue). The Vue counterpart of [`@p2-inc/keycloak-web-react`](https://www.npmjs.com/package/@p2-inc/keycloak-web-react): the same views, the same markup and the same `data-kc-part` hooks.

## Install

```bash
npm install @p2-inc/keycloak-web @p2-inc/keycloak-web-vue @p2-inc/keycloak-web-vue-components
```

Vue 3.3 or later. `@p2-inc/keycloak-web-vue` is a peer dependency; this package re-exports its `createKeycloak`, `provideKeycloak` and `useKeycloak` (and the `KeycloakState` and `KeycloakVueOptions` types), so the app imports everything Vue from here.

## Set up

Install the `createKeycloak` plugin; the components read the instance and the signed-in state from it.

```ts
import { createApp } from 'vue';
import { KeycloakWeb } from '@p2-inc/keycloak-web';
import { createKeycloak } from '@p2-inc/keycloak-web-vue-components';
import App from './App.vue';

const kc = KeycloakWeb.configure({ issuer: 'https://auth.example.com/realms/acme', clientId: 'acme-web' });

createApp(App).use(createKeycloak(kc, { strings: { signIn: 'Log in' } })).mount('#app');
```

`strings` (optional) replaces some or all default strings of every component; each component also takes its own `strings` prop.

## Sign in

```vue
<script setup lang="ts">
import { SignIn, StepUpBoundary, useKeycloak } from '@p2-inc/keycloak-web-vue-components';

const { isAuthenticated, restoring, user, signOut } = useKeycloak();
</script>

<template>
  <StepUpBoundary>
    <template v-if="!restoring">
      <SignIn v-if="!isAuthenticated" title="Sign in to Acme" @result="(r) => console.log(r.kind)" />
      <button v-else @click="signOut()">Sign out {{ user?.name }}</button>
    </template>
  </StepUpBoundary>
</template>
```

`<SignIn>` renders the flow Keycloak sends: change the flow in the admin console and the app follows without a release. It offers "Create an account" and "Forgot password?" when the realm allows them and switches in place (`:links="false"` turns them off). The other views: `<SignUp>`, `<ResetPassword>`, `<StepUp>` (`acr-values`, `max-age`) and `<RequiredAction>` (`alias`: `UPDATE_PASSWORD`, `VERIFY_EMAIL`, `webauthn-register-passwordless`…).

| React | Vue |
| --- | --- |
| `onResult` | `@result` (authorized credentials are already stored) |
| `title` | `title` prop or `#title` slot; `:title="null"` hides the heading |
| `components={{ password: MyPassword }}` | `:components="{ password: MyPassword }"`, or a `#challenge-password="props"` slot (a slot wins over `components`) |
| `render={(props) => …}` | the default slot: `#default="{ controller, state, strings, challengeView, alternatives }"`, with `<component :is="challengeView" />` |
| `className` | `class` and other attributes, on the root element |
| `parameters`, `autoSelectPasskey`, `passkeyAutofill`, `showCancel` | the same props |

`<StepUpBoundary>` lets `kc.fetch` step up: when a resource server answers `insufficient_user_authentication`, it shows `<StepUp>` in a modal `<dialog>` (teleported to `body`) and retries the request once it succeeded. Replace the dialog with the `#step-up="{ request, done }"` slot; call `done(true)` after a successful step-up, `done(false)` otherwise. Concurrent step-ups wait for the first one's outcome.

## Replace a challenge

Every challenge type has a default component (`defaultChallengeComponents`). A replacement gets `ChallengeProps<T>`: the challenge, the whole set, the flow context, the controller, the strings, `isSubmitting`, `verifying` and `submit(answer)`.

```vue
<!-- MyPassword.vue -->
<script setup lang="ts">
import { ref } from 'vue';
import { Field, type ChallengeProps } from '@p2-inc/keycloak-web-vue-components';

const props = defineProps<ChallengeProps<'password'>>();
const password = ref('');
</script>

<template>
  <form data-kc-part="form" data-kc-challenge="password" @submit.prevent="props.submit({ kind: 'password', password })">
    <Field v-model="password" label="Password" name="password" type="password" autocomplete="current-password" />
    <button data-kc-part="submit" :disabled="props.isSubmitting">Sign in</button>
  </form>
</template>
```

`ChallengeComponents` maps every challenge type to a component, so a map that misses one does not compile. In TSX or a render function, `defineComponent((props: ChallengeProps<'password'>) => () => …, { props: [...challengePropNames] })` declares the props.

## Account widgets

```vue
<script setup lang="ts">
import { Credentials, OrganizationSwitcher, Profile, Sessions } from '@p2-inc/keycloak-web-vue-components';
</script>

<template>
  <OrganizationSwitcher title="Organization" @switched="(org) => console.log('now in', org.name)" />
  <Profile @saved="(profile) => console.log('saved', profile)" />
  <Credentials :max-auth-age="300" :hidden-types="['password']" @changed="console.log('credentials changed')" />
  <Sessions :title="null" @changed="console.log('signed out a session')" />
</template>
```

On Keycloak's account REST API (and keycloak-orgs for organizations); each renders nothing while nobody is signed in. `<Profile>` follows the realm's user profile and shows Keycloak's field errors; `<Credentials>` adds passkeys with the browser's dialog, runs the other types' required actions in place and asks the user to confirm it's them before removing one; `<OrganizationSwitcher>` refreshes the tokens so `active_organization` follows. The events are the ones the web components fire (`kc-saved`, `kc-changed`, `kc-switched`), without the prefix.

## Style

No CSS. The markup is the React components' markup, so the web components' default theme styles it unchanged: link `@p2-inc/keycloak-elements/theme.css` and put `data-kc-theme` (`auto`, `light` or `dark`) on a wrapper, or on the component itself. Theme it with the `--kc-*` custom properties, or write your own CSS for the `data-kc-part`, `data-kc-challenge` and `data-kc-status` hooks.

```vue
<div data-kc-theme="auto"><SignIn /></div>
```

## Your own UI

`useLogin(options)` returns a `LoginController`, started when the component mounts and disposed with it, and its `state` as a ref; `useFlowsSupported()` returns the realm's `native_flow`s. The views are built on them.

## Nuxt

Render the components on the client only (`<ClientOnly>`, or a `.client.vue` component), and create the instance and install the plugin in a client plugin (`plugins/keycloak.client.ts`): the SDK uses `window`, IndexedDB and WebCrypto. Nothing in this package touches `window` when it is imported.

Guide: [docs/web-integration.md](https://github.com/p2-inc/native-apps/blob/main/docs/web-integration.md). Apache-2.0.
