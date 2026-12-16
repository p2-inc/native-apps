# Web SDK

Sign users in to Keycloak from a single-page app with the app's own screens, over the same challenge protocol as the native SDKs ([spec/22](../spec/22-web-sdk.md)). A pnpm workspace:

| Directory | Package | What |
| --- | --- | --- |
| [`packages/keycloak-web`](packages/keycloak-web) | `@p2-inc/keycloak-web` | Framework-free core: the login flow, tokens and DPoP, passkeys, the popup fallback, step-up for `fetch`, and `LoginController` for any UI |
| [`packages/keycloak-web-react`](packages/keycloak-web-react) | `@p2-inc/keycloak-web-react` | Hooks and unstyled React components (`<SignIn>`, `<StepUp>`, `<RequiredAction>`, `<StepUpBoundary>`, the account widgets) |
| [`packages/keycloak-elements`](packages/keycloak-elements) | `@p2-inc/keycloak-elements` | Web components with a styled default (`<kc-sign-in>`, `<kc-profile>`, `<kc-credentials>`…) and a script-tag bundle |
| [`packages/keycloak-web-vue`](packages/keycloak-web-vue) | `@p2-inc/keycloak-web-vue` | Reactive auth state for Vue 3 (`createKeycloak` plugin, `useKeycloak()` composable); no UI |
| [`packages/keycloak-web-vue-components`](packages/keycloak-web-vue-components) | `@p2-inc/keycloak-web-vue-components` | Unstyled Vue 3 components on `@p2-inc/keycloak-web-vue` (`<SignIn>`, `<StepUp>`, `<RequiredAction>`, `<StepUpBoundary>`, the account widgets), with the React components' markup |
| [`registry`](registry) | (shadcn registry) | Styled copies of the React components for shadcn/ui apps, installed with `npx shadcn add` |
| [`registry-vue`](registry-vue) | (shadcn-vue registry) | The same styled components as Vue single-file components for shadcn-vue apps, installed with `npx shadcn-vue add` |
| [`demo`](demo) | (private) | Vite app against the compose demo realm (`/` React, `/elements.html` web components, `/shadcn.html` the shadcn registry, `/shadcn-vue.html` the shadcn-vue registry, `/vue.html` the Vue components) |

```bash
pnpm install
pnpm typecheck    # tsc, and vue-tsc for the single-file components
pnpm test         # the core replays ../keycloak-native-auth/demo/transcripts; the Vue components and the shadcn-vue registry also check their markup against React's
pnpm build
pnpm --filter keycloak-web-demo dev   # http://localhost:5173, needs `docker compose up` in keycloak-native-auth/demo
```

Start the demo realm from a clean state: Keycloak imports `realm-export/demo-realm.json` only into an empty database, and a stopped postgres container keeps the realm of an earlier run.

```bash
cd ../keycloak-native-auth/demo
docker compose down -v   # removes the old containers and volumes, so the current realm export is imported
docker compose up
```

The demo pages sign in with the `demo-web` client; `VITE_KEYCLOAK_CLIENT_ID` picks another one, such as `demo-native-org` (organization selection) or `demo-native-magic-link` (magic link). On every page, `?prompt=select_account` and `?account_hint=<organization id>` in the URL are passed to the sign-in, e.g. http://localhost:5173/?prompt=select_account with `VITE_KEYCLOAK_CLIENT_ID=demo-native-org`.

The README's sign-in GIF (`docs/media/native-login-{light,dark}.gif`) is recorded from `/shadcn.html` in headless Chrome, twice: in a drawn browser window (`demo/record/frame.html`) whose address bar stays on one URL, and in a drawn phone (`demo/record/frame-phone.html`), then put side by side. Each take is also kept on its own, as `native-login-browser-*.gif` and `native-login-phone-*.gif`. The phone take is the web SDK at phone size, until there is a recording of the iOS demo app. With the demo realm and the dev server running, and `ffmpeg` installed, `pnpm --filter keycloak-web-demo record:gif` records everything again; `-- phone`, `-- browser`, `-- light` or `-- dark` narrow it down. It isn't part of CI.

Guide: [docs/web-integration.md](../docs/web-integration.md).
