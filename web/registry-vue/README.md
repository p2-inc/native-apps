# shadcn-vue registry

Styled, editable Vue copies of the [shadcn/ui registry](../registry)'s components, for apps built with [shadcn-vue](https://www.shadcn-vue.com). `npx shadcn-vue add` copies the single-file components into your app, where they are yours to change; the flow logic stays in [`@p2-inc/keycloak-web-vue-components`](../packages/keycloak-web-vue-components) (`useLogin`, `StepUpBoundary`), so Keycloak can still change the login flow without a release of your app.

| Item | Installs | Components |
| --- | --- | --- |
| `keycloak-sign-in` | `components/keycloak-sign-in/`, `components/keycloak-challenges/` | `SignIn` (with sign-up and "forgot password" links), `SignUp`, `ResetPassword`, `StepUp`, `RequiredAction`, `StepUpDialog`, and one component per challenge type |
| `keycloak-account` | `components/keycloak-account/` (and `keycloak-sign-in`) | `Profile`, `Credentials`, `Sessions`, `OrganizationSwitcher` |

```bash
npx shadcn-vue@latest add https://raw.githubusercontent.com/p2-inc/native-apps/main/web/registry-vue/public/r/keycloak-sign-in.json
npx shadcn-vue@latest add https://raw.githubusercontent.com/p2-inc/native-apps/main/web/registry-vue/public/r/keycloak-account.json
```

To pin a release, replace `main` in the URL with its tag. The items need Vue 3.5 or later and a shadcn-vue project (`npx shadcn-vue@latest init`); the CLI adds the primitives they use (`button`, `input`, `label`, `card`, `alert`, `checkbox`, `dialog`, and for the account item `badge`, `separator`, `textarea`) and installs `@p2-inc/keycloak-web`, `@p2-inc/keycloak-web-vue`, `@p2-inc/keycloak-web-vue-components`, `@lucide/vue` and `cn`.

```ts
// main.ts
import { createApp } from 'vue';
import { KeycloakWeb } from '@p2-inc/keycloak-web';
import { createKeycloak } from '@p2-inc/keycloak-web-vue';
import App from './App.vue';

const kc = KeycloakWeb.configure({ issuer: 'https://auth.example.com/realms/acme', clientId: 'acme-web' });

createApp(App).use(createKeycloak(kc)).mount('#app');
```

```vue
<!-- App.vue -->
<script setup lang="ts">
import { useKeycloak } from '@p2-inc/keycloak-web-vue';
import { Credentials, Profile, Sessions } from '@/components/keycloak-account';
import { SignIn, StepUpDialog } from '@/components/keycloak-sign-in';

const { isAuthenticated, restoring } = useKeycloak();
</script>

<template>
  <StepUpDialog>
    <template v-if="!restoring">
      <template v-if="isAuthenticated"><Profile /><Credentials /><Sessions /></template>
      <SignIn v-else title="Sign in to Acme" />
    </template>
  </StepUpDialog>
</template>
```

Releases of `@p2-inc/keycloak-web-vue-components` after 0.7.1 also export `createKeycloak`, `provideKeycloak` and `useKeycloak`, so an app can import all of its Vue API from that one package. The registry's components import `useKeycloak` from `@p2-inc/keycloak-web-vue`, so they work with 0.7.1 too.

The props are the React registry's, in Vue's idioms: `onResult`, `onSaved`, `onChanged` and `onSwitched` are the `result`, `saved`, `changed` and `switched` events; `footer` is the `#footer="{ state }"` slot; `className` is `class`. `:title="null"` hides an account widget's heading (and the heading of a `bare` sign-in card). `:components="{ password: MyPassword }"` replaces the component of a challenge type; a replacement declares `defineProps<ChallengeProps<'password'>>()`.

Client settings, sign-up, step-up and tokens: [docs/web-integration.md](../../docs/web-integration.md).

## Working on the registry

The sources are in `src/components/keycloak-*/`, next to the shadcn-vue primitives they use (`src/components/ui`, the new-york style, added with `shadcn-vue add` for typechecking and tests). `registry.json` lists the items; `pnpm build` (`shadcn-vue build`) writes `public/r`, which is committed and served from GitHub, and CI fails when it does not match the sources. `pnpm test` runs the components against the recorded Keycloak exchanges, renders every recorded challenge with both registries and compares the markup with the React registry's (classes and the primitives' own internals aside), and checks that `registry.json` lists every source file. `pnpm --filter keycloak-web-demo dev` serves them at http://localhost:5173/shadcn-vue.html against the compose demo realm.

Keep the two registries in step: a change to a component in `../registry` belongs here too, and the parity test fails until the markup matches.
