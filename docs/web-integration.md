# Integrating the web SDK

[Index](README.md) · [Protocol](protocol-and-flows.md) · [Vue, Angular, Svelte](web-frameworks.md) · [React Native integration](react-native-integration.md) · [Plan and decisions (spec/22)](../spec/22-web-sdk.md)

`@p2-inc/keycloak-web` signs users in to Keycloak from a single-page app with the app's own screens: no redirect, no iframe. It speaks the same challenge protocol as the iOS, Android, React Native and Flutter SDKs, so the login flow you build in the admin console (passwords, passkeys, one-time codes, push approval, PINs, required actions, step-up) runs unchanged. `@p2-inc/keycloak-web-react` adds hooks and unstyled React components on top, and `@p2-inc/keycloak-web-vue-components` the same components for Vue.

Use it for **first-party** apps only. Redirecting to Keycloak's login page remains the right choice for third-party apps, because only Keycloak's own page shows the user which site they are typing their password into (see [spec/22 D13](../spec/22-web-sdk.md#1-decisions)).

## Requirements

- Keycloak 26.4 or later with the native-auth extensions of this release (the challenge endpoint answers CORS from this release on).
- A browser with WebCrypto, IndexedDB and `fetch` (every current browser) on `https` or `localhost`.
- React 18.2 or later for the React package; Vue 3.3 or later for the Vue packages.

## Configure the client

In the realm, create (or reuse) a public OpenID Connect client:

| Setting | Value |
| --- | --- |
| Client authentication | Off (public client) |
| Standard flow | On |
| PKCE method (Advanced) | S256 |
| Attribute `native-auth.enabled` | `true` |
| Web origins | Your app's origin, e.g. `https://app.example.com` |
| Valid redirect URIs | An exact callback on your origin, e.g. `https://app.example.com/callback.html` |
| Attribute `native-auth.web-fallback-redirect-uri` | The same callback, used by the popup fallback |

For passkeys, add your app's origin to **Authentication → Policies → Webauthn Passwordless Policy → Extra Origins**, and make the policy's **Relying Party ID** a parent domain of both hosts, e.g. `example.com` for `app.example.com` and `auth.example.com`. On Phase Two hosted clusters that means a custom domain for Keycloak on your own domain.

## Install

```bash
npm install @p2-inc/keycloak-web @p2-inc/keycloak-web-react
# or, for web components with a styled default:
npm install @p2-inc/keycloak-web @p2-inc/keycloak-elements
# Vue: reactive auth state and unstyled Vue components:
npm install @p2-inc/keycloak-web @p2-inc/keycloak-web-vue @p2-inc/keycloak-web-vue-components
```

For shadcn/ui apps, see [With shadcn/ui](#with-shadcnui); for Vue apps on shadcn-vue, [With shadcn-vue](#with-shadcn-vue).

## Sign in with React

```tsx
import { KeycloakWeb } from '@p2-inc/keycloak-web';
import { KeycloakProvider, SignIn, StepUpBoundary, useKeycloak } from '@p2-inc/keycloak-web-react';

const kc = KeycloakWeb.configure({
  issuer: 'https://auth.example.com/realms/acme',
  clientId: 'acme-web',
});

function App() {
  const { isAuthenticated, restoring, user, signOut } = useKeycloak();
  if (restoring) return null;
  if (!isAuthenticated) return <SignIn onResult={(r) => console.log(r.kind)} />;
  return <button onClick={signOut}>Sign out {String(user?.name)}</button>;
}

export default () => (
  <KeycloakProvider kc={kc}>
    <StepUpBoundary>
      <App />
    </StepUpBoundary>
  </KeycloakProvider>
);
```

`KeycloakProvider` restores a stored session on mount (a reload keeps the user signed in) and finishes a full-page fallback that returned to the app. `<SignIn>` renders the flow Keycloak sends, one challenge at a time, with "Try another way" for the alternatives.

### Styling and replacing screens

The components ship without CSS. Every element carries a `data-kc-part` attribute (`root`, `title`, `form`, `field`, `label`, `input`, `error`, `submit`, `secondary`, `alternatives`, `alternative`, `cancel`, …) and forms carry `data-kc-challenge="<type>"`. Style them from your stylesheet; the [demo's stylesheet](../web/demo/src/styles.css) is a starting point.

Replace the screen of one challenge type and keep the rest:

```tsx
import type { ChallengeProps } from '@p2-inc/keycloak-web-react';

function MyPassword({ challenge, submit, isSubmitting }: ChallengeProps<'password'>) {
  // render your own form; call submit({ kind: 'password', password }) to answer
}

<SignIn components={{ password: MyPassword }} />;
```

Or take the whole layout with `render`, or drive the flow yourself with `useLogin()` (a `LoginController` and its state). Strings are English by default; pass `strings` to `KeycloakProvider` or a component to replace some or all of them.

### With shadcn/ui

For apps on [shadcn/ui](https://ui.shadcn.com), a registry installs styled copies of the components into your code, where you own them:

```bash
npx shadcn@latest add https://raw.githubusercontent.com/p2-inc/native-apps/main/web/registry/public/r/keycloak-sign-in.json
npx shadcn@latest add https://raw.githubusercontent.com/p2-inc/native-apps/main/web/registry/public/r/keycloak-account.json
```

`@/components/keycloak-sign-in` then has `SignIn`, `SignUp`, `ResetPassword`, `StepUp`, `RequiredAction` and `StepUpDialog` as shadcn cards and dialogs, and `@/components/keycloak-account` has `Profile`, `Credentials`, `Sessions` and `OrganizationSwitcher`. They take the same props as the package's components and use its hooks, so the flow still comes from Keycloak. See [the registry's README](../web/registry/README.md).

## Sign-up and forgot password

When the realm allows them (**Realm settings → Login → User registration / Forgot password**) and has the `native-registration` / `native-reset-credentials` flows (module `native-auth-registration`), `<SignIn>` offers "Create an account" and "Forgot password?" on the screens that identify the user (username, password, passkey) and switches in place; `links={false}` hides them. `<SignUp>` and `<ResetPassword>` are the same views on their own.

- **Sign-up** shows the realm's user profile for registration (labels, required fields, select options) and a password; Keycloak validates it (duplicate username or email, the password policy) and the errors appear under their fields. Email verification and terms then run as usual, and the new user is signed in.
- **Forgot password** asks for the username or email, emails a code (the realm's SMTP settings), asks for a new password and signs the user in. It does not reveal whether an account exists.

Without React: `kc.authentication().startLogin({ flow: 'registration' })` or `{ flow: 'reset_credentials' }`; `(await kc.metadata()).flowsSupported` says what the realm allows.

## Account widgets

Drop-in screens for the signed-in user, on Keycloak's account REST API (the API of Keycloak's own account console). Each renders nothing while nobody is signed in, and is unstyled like `<SignIn>` (each root carries `data-kc-widget`, every element a `data-kc-part`).

```tsx
import { Credentials, OrganizationSwitcher, Profile, Sessions } from '@p2-inc/keycloak-web-react';

<OrganizationSwitcher />
<Profile />
<Credentials />
<Sessions />
```

- **`<Profile>`** shows the realm's user profile (labels, required and read-only attributes, select options) and saves it; Keycloak validates it, and its errors appear under their fields.
- **`<Credentials>`** lists how the user signs in (password, authenticator app, passkeys, recovery codes, and the PIN and phone approval of Phase Two's extensions) with add, change, rename and remove. A passkey is added with the browser's passkey dialog; other types run their required action in place (`<RequiredAction>`), with the browser fallback for actions without a native screen. Removing a credential asks to confirm and, when the sign-in is older than `maxAuthAge` seconds (default 300), asks the user to confirm it's them first.
- **`<Sessions>`** lists where the user is signed in, with sign-out per session and "Sign out everywhere else".
- **`<OrganizationSwitcher>`** lists the user's organizations ([keycloak-orgs](https://github.com/p2-inc/keycloak-orgs)) and switches the active one; the tokens are refreshed so the `active_organization` claim follows. The SDK asks keycloak-orgs to only switch (`tokens=false`, keycloak-orgs 0.203 and later); an older keycloak-orgs answers with a token set of its own, and the SDK keeps its own tokens and revokes the refresh token of that set. It renders nothing without the extension or without organizations.

Keycloak sends message keys instead of text for profile labels, credential types and validation errors (`${firstName}`, `otp-display-name`, `error-invalid-email`). The widgets resolve them through `strings.messages` (English defaults for Keycloak's common keys; an unknown key reads as words). Add your realm's custom attributes there, or translate the whole catalog.

To choose the organization at sign-in, pass `parameters={{ prompt: 'select_account' }}` to `<SignIn>` (the user picks one when they have several) or `parameters={{ accountHint: orgId }}` (sign in to that one), with `native-select-org` in the flow ([Organizations](protocol-and-flows.md#organizations)). The picker is the `organization_select` challenge, replaceable through `components` like any other.

With `native-magic-link` in the flow ([Magic link](protocol-and-flows.md#magic-link)), `<SignIn>` offers "Email me a sign-in link" next to the password. After the user sends it, the screen waits while the `LoginController` polls (its `pollMagicLink` option, default `true`), and signs the user in as soon as they open the link, on this device or another. The screen is the `magic_link` challenge (`MagicLinkChallenge`, or the `magic_link` renderer of the web components); without the components, answer with `{ kind: 'magicLinkSend' }` and `{ kind: 'magicLinkPoll' }`.

Without React: `kc.account()` (`profile`, `updateProfile`, `credentials`, `renameCredential`, `removeCredential`, `devices`, `signOutSession`, `signOutOtherSessions`, `linkedAccounts`, `unlinkAccount`) and `kc.organizations()` (`mine`, `activeId`, `switchTo`).

Requirements: the access token needs the `account` audience, which Keycloak adds when the user has the `manage-account` role of the `account` client (part of the realm's default roles) and the client has the `roles` scope (a default scope). The account API answers CORS for the token's `allowed-origins`, so the app's origin must be one of the client's Web Origins, as for sign-in.

## Captcha

With `native-captcha` in the flow ([Captcha](protocol-and-flows.md#captcha)), sign-in starts with an ALTCHA proof of work, verified by Keycloak through keycloak-bot-protection. It is optional on the server; strongly recommend it for embedded web login (it is one of the answers to the FiPA draft's objections to browser use, with DPoP and the per-login limits), and for any internet-facing native login. Put it in the flow of every native client of the realm, not only the web client's: the challenge endpoint is the same for all of them.

There is nothing to wire up: the `LoginController` solves the puzzle as soon as it arrives (in a Web Worker, so the page stays responsive; on the main thread when the page's CSP has no `worker-src blob:`) and submits it, usually in well under a second, then the username screen appears. Meanwhile `state.verifying` is `true` and `<SignIn>`, `<kc-sign-in>` and the shadcn copy show "Verifying you're not a bot…" (`strings.captchaVerifying`). A refused answer comes back with a fresh puzzle, which is solved again. The page must be a secure context (HTTPS or `localhost`) for Web Crypto; otherwise the screen shows `captcha_failed` with "Try again" (`controller.solveCaptcha(challenge)`). Turn the automatic solving off with `solveCaptcha: false`; without the controller, `solveAltcha(challenge.params.puzzle, { signal })` returns the `payload` to send as `{ kind: 'captcha', payload }`.

## Web components

`@p2-inc/keycloak-elements` puts the same screens in any page, with any framework or none, and with a styled default. One call connects every element on the page:

```html
<kc-signed-out><kc-sign-in heading="Sign in to Acme"></kc-sign-in></kc-signed-out>
<kc-signed-in>
  <kc-profile></kc-profile>
  <kc-credentials></kc-credentials>
  <kc-sessions></kc-sessions>
</kc-signed-in>

<script type="module">
  import { configure } from '@p2-inc/keycloak-elements';
  const kc = configure({ issuer: 'https://auth.example.com/realms/acme', clientId: 'web' });
  document.querySelector('kc-sign-in').addEventListener('kc-result', (e) => console.log(e.detail.kind));
</script>
```

Without a build step, load the script-tag bundle (the elements, the SDK and Lit in one file) and use the global `KeycloakElements`:

```html
<script src="https://cdn.jsdelivr.net/npm/@p2-inc/keycloak-elements@0.5.0/dist/keycloak-elements.iife.js"></script>
<script>
  KeycloakElements.configure({ issuer: 'https://auth.example.com/realms/acme', clientId: 'web' });
</script>
```

`configure()` restores the stored session, adds the default theme and a step-up dialog for `kc.fetch` (each can be turned off), and returns the `KeycloakWeb` instance. The elements:

| Element | What | Events |
| --- | --- | --- |
| `<kc-sign-in>` | Sign-in, with "Create an account" and "Forgot password?" when the realm allows them (`no-links` hides them) | `kc-result` |
| `<kc-sign-up>`, `<kc-reset-password>` | Registration and "forgot password" on their own | `kc-result` |
| `<kc-step-up acr-values="2">`, `max-age="0"` | A step-up in the current session | `kc-result` |
| `<kc-required-action alias="UPDATE_PASSWORD">` | An app-initiated action | `kc-result` (with `kcActionStatus`) |
| `<kc-profile>` | The user profile | `kc-saved` |
| `<kc-credentials max-auth-age="300" hidden-types="…">` | Password, authenticator apps, passkeys, recovery codes | `kc-changed` |
| `<kc-sessions>` | Devices and sessions with sign-out | `kc-changed` |
| `<kc-organization-switcher>` | The active organization (keycloak-orgs) | `kc-switched` |
| `<kc-signed-in>`, `<kc-signed-out>` | Show their children by sign-in state (both hidden while the session is restored) | |

Every element takes `heading`, `theme="light|dark"` (default: follows the system), `unstyled`, and the properties `kc` (another instance) and `strings`. The login elements also take `parameters`, `renderers` (replace one challenge's template, like `components` in React), `auto-select-passkey` and `no-passkey-autofill`.

The elements render in the light DOM, not in a shadow root, so password managers, autofill, passkey autofill and `<label for>` work as in any form, and the page's CSS reaches every part. They use the same `data-kc-part` hooks as the React components. The default theme is in the `keycloak-elements` cascade layer and wraps every selector in `:where()`, so any rule of the page wins. Change it through custom properties:

```css
kc-sign-in, kc-profile {
  --kc-color-accent: #0f766e;
  --kc-radius: 4px;
  --kc-font: 'Inter', sans-serif;
}
```

The other properties are `--kc-font-size`, `--kc-gap`, `--kc-control-height`, `--kc-color-text`, `-muted`, `-surface`, `-subtle`, `-border`, `-accent-text`, `-danger` and `-danger-text`. For a strict `style-src`, `configure(kc, { injectStyles: false })` and link `@p2-inc/keycloak-elements/theme.css`. The theme also styles the React components inside an element with `data-kc-theme="auto"`.

## Step-up and app-initiated actions

- `<StepUp acrValues="2" />` asks only for what the requested level still needs; `<StepUp maxAge={0} />` asks for every factor again ("Confirm it's you").
- To require a level rather than request it, pass an essential `acr` in `claims` (spec/03 §2.1) through `parameters`: `<SignIn parameters={{ claims: essentialAcrClaims(['2']) }} />` (or `kc.authentication().startLogin({ claims: essentialAcrClaims(['2']) })`). A login that cannot reach the level then fails with `unmet_authentication_requirements` (`NativeAuthErrorCode.unmetAuthenticationRequirements`, in `onResult` as `{ kind: 'failed', error }`) instead of signing in at a lower `acr`, and the flow ends. `claims` takes any JSON object; `start()` refuses with `invalid_parameter` a value longer than 4096 characters once serialized, or one next to a `claims` entry in `additionalParameters`. The Vue components and web components take the same `parameters`.
- `<RequiredAction alias="UPDATE_PASSWORD" />` runs a required action for the signed-in user (also `VERIFY_EMAIL`, `webauthn-register-passwordless`, `phasetwo-configure-pin`); `onResult` carries `kcActionStatus` (`success`, `cancelled`, `error`).
- `kc.fetch(url, init)` calls your API with the user's token: `Authorization: DPoP …` plus a proof when the token is bound. When the API answers RFC 9470 `insufficient_user_authentication` (`WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values="2"`), `<StepUpBoundary>` shows a step-up dialog and the request is retried once it succeeds.

## Passkeys

- **Sign in:** a `passkey` challenge shows "Continue with a passkey". When the flow offers a discoverable passkey next to the username, the username field also lists passkeys in its autofill (`autocomplete="username webauthn"`).
- **Add one after sign-in:** `await kc.registerNewPasskey('My laptop')`. When Keycloak answers `insufficient_authorization` (the login is older than the realm allows), run `<StepUp maxAge={0} />` and try again.

## The browser fallback

Steps without a native variant (an unsupported required action, an identity provider) end in `redirect_to_web`. `<SignIn>` then offers "Open window": Keycloak's page opens in a popup, and when it reaches your callback the popup closes and the app is signed in. Serve a callback page that calls `completeWebFallbackPopup()` (see [`web/demo/callback.html`](../web/demo/callback.html)). Without the SSO cookie session below, Keycloak's page asks a signed-in user to sign in again; with it, the popup goes straight to the action.

## The SSO cookie session

By default only your app is signed in: Keycloak's own pages (your other apps on the realm, the account console, the browser fallback) do not know the user. The SSO cookie session signs the browser in to Keycloak too, for the same user session as your app ([spec/22 §6](../spec/22-web-sdk.md#6-phase-6-the-sso-cookie-session)).

**Recommended: put Keycloak on a custom domain that matches your app's domain**, for example `auth.example.com` for an app on `app.example.com` (passkeys want the same setup). Then the SDK signs the browser in to Keycloak in the background right after the embedded sign-in, and signing in never needs a redirect:

1. Set the client attribute `native-auth.web-sso-cookie` to `true`. The client needs the exact `native-auth.web-fallback-redirect-uri` from the table above, listed among its redirect URIs: its origin is your app's origin, the only one Keycloak accepts these requests from. Keep DPoP on (the default): Keycloak gives an SSO cookie code only to a DPoP-bound session unless the client also sets `native-auth.web-sso-cookie-allow-without-dpop=true`.
2. Turn it on in the SDK:

```ts
const kc = KeycloakWeb.configure({
  issuer: 'https://auth.example.com/realms/acme',
  clientId: 'web',
  ssoCookie: 'fetch',
  onSsoCookie: (result) => {
    // { status: 'set' } or { status: 'refused', reason: 'cross_site_blocked' | <error code> }
  },
});
```

After each sign-in (also sign-up and password reset), once `onResult` has run, the SDK posts a one-time code to Keycloak with a credentialed `fetch`, then asks Keycloak whether the browser kept the cookie, and reports the outcome to `onSsoCookie`. The page does not move. `kc.setSsoCookie()` does the same on demand and resolves with the same result.

### Why the domain matters

Keycloak's cookies live on Keycloak's host. Whether the browser keeps a cookie from a background request depends on the **site**: the scheme plus the registrable domain. Subdomains and ports do not count, so `auth.example.com` and `app.example.com` are the same site even though they are different origins.

| Keycloak | Your app | Same site? | `ssoCookie: 'fetch'` |
| --- | --- | --- | --- |
| `auth.example.com` (custom domain) | `app.example.com` | yes | `set` in every browser |
| `auth.example.com` | `example.com` | yes | `set` in every browser |
| a provider's domain, e.g. `acme.keycloak-host.example` | `app.example.com` | no | depends on the browser's third-party cookie rules: Safari refuses it, Chrome keeps it while third-party cookies are allowed, Firefox may keep it only in a partition for your app's site (then Keycloak's own pages do not see it, although the check, made from your app, does). The SDK reports `refused` with `cross_site_blocked` when the browser did not keep it |

When `onSsoCookie` reports `cross_site_blocked`, set up a custom domain for Keycloak on your app's domain. Your app's own session is never affected by a refusal, and nothing navigates.

### Without a matching custom domain

Two fallback modes set the cookie in a top-level navigation, which every browser treats as first-party:

- `ssoCookie: 'popup'`: the page stays. A small popup sets the cookie right after a quick sign-in (while the click still counts as user activation). Otherwise call `kc.setSsoCookie({ mode: 'popup' })` from a click, for example on an "Account settings" button that then opens the account console. This is also what to offer after a `cross_site_blocked` refusal in `fetch` mode.
- `ssoCookie: 'redirect'`: after each sign-in, once `onResult` has run, the page goes through Keycloak and back to your callback page, which hands the URL to the app (the demo's [`callback.html`](../web/demo/callback.html) does). `KeycloakProvider`, the web components and the Vue plugin finish it with `kc.handleRedirectCallback()`: the URL the user was on is put back, the session is restored from IndexedDB, and the outcome goes to `onSsoCookie` (`callback.ssoCookie` is `set` or `failed`). The app reloads once per sign-in, and it needs the default IndexedDB storage.

In every mode, the browser fallback of a signed-in user sets the cookie on its way to Keycloak's page, so Keycloak goes straight to the action instead of asking for the password.

With any mode but `off`, `kc.signOut()` ends the whole Keycloak session (every app that joined it through the browser), not only the app's tokens; signing out in another app ends the app's session at its next refresh. Failures never sign the user out of the app: the outcome is reported (`onSsoCookie`, plus a warning through `onWarning`) and the app's own session goes on. The login CSRF defense is the browser's `Origin` header on the request Keycloak receives, so keep the callback page on your app's origin.

## Tokens and sessions

| What | Where |
| --- | --- |
| Access token, ID token | Memory |
| Refresh token, post-login `auth_session` | IndexedDB, bound by DPoP to the key below |
| DPoP private key | IndexedDB, a non-extractable `CryptoKey` (it cannot be read, only used by this origin) |

An embedded sign-in creates a Keycloak user session on the server but sets no Keycloak cookie in the browser (unless you turn on [the SSO cookie session](#the-sso-cookie-session)). The refresh token keeps the user signed in until the realm's SSO idle or maximum lifetime ends that session. Refreshes are serialized across tabs, and every tab of the origin follows sign-in, refresh and sign-out. `kc.signOut()` revokes the refresh token (ending the Keycloak session) and forgets the key. Use `storage: 'memory'` to keep nothing across reloads.

Add your Keycloak origin to the page's Content Security Policy `connect-src`.

## Without React

```ts
const flow = await kc.authentication().startLogin({ scope: 'openid profile' });
let step = await flow.start();
// step.kind: 'challenges' | 'authorized' | 'redirectToWeb'
step = await flow.respond({ kind: 'username', username: 'alice' }, step.challenges[0]);
```

`new LoginController(kc, { onResult })` adds the UI behavior (which challenge to show, push polling, passkey autofill, the popup) for any framework; subscribe to it like a store.

A login that Keycloak ends with an error (`access_denied` for a user outside the client's organizations, an expired session…) finishes with `{ kind: 'failed', error }`. The components show the message (the server's `error_description` when it sends one) with a "Try again" button; in your own UI, `failureMessage(strings, state.phase)` gives the text and `controller.restart()` starts the login over.

### Vue

`@p2-inc/keycloak-web-vue` gives Vue 3 apps the signed-in state that `useKeycloak()` gives React: `app.use(createKeycloak(kc))` restores the session once, and `useKeycloak()` in any component returns `kc`, `signOut()` and read-only refs `isAuthenticated`, `restoring`, `user` and `credentials`.

`@p2-inc/keycloak-web-vue-components` renders the screens on top of it: `<SignIn>`, `<SignUp>`, `<ResetPassword>`, `<StepUp>`, `<RequiredAction>`, `<StepUpBoundary>`, `<Profile>`, `<Credentials>`, `<Sessions>` and `<OrganizationSwitcher>`, with `useLogin()` and `useFlowsSupported()` for your own. They are the React components in Vue, with the same markup, so the web components' `theme.css` styles them inside a `data-kc-theme` wrapper. The package re-exports `createKeycloak`, `provideKeycloak` and `useKeycloak`, so the app imports everything Vue from it:

```vue
<script setup lang="ts">
import { Profile, SignIn, StepUpBoundary, useKeycloak } from '@p2-inc/keycloak-web-vue-components';

const { isAuthenticated, restoring } = useKeycloak();
</script>

<template>
  <StepUpBoundary>
    <div v-if="!restoring" data-kc-theme="auto">
      <SignIn v-if="!isAuthenticated" title="Sign in to Acme" @result="(r) => console.log(r.kind)" />
      <Profile v-else />
    </div>
  </StepUpBoundary>
</template>
```

React's props map to Vue idioms: `onResult` is the `result` event, a challenge component is replaced through `components` or a `#challenge-<type>` slot, the default scoped slot replaces the layout (`render` in React), `#title` replaces the heading, and the account widgets emit `saved`, `changed` and `switched`. See the [README](../web/packages/keycloak-web-vue-components/README.md). The web components work in Vue too ([Vue, Angular, Svelte](web-frameworks.md#vue)); with them, `@p2-inc/keycloak-web-vue` alone gives the auth state.

#### With shadcn-vue

For Vue apps on [shadcn-vue](https://www.shadcn-vue.com), a second registry installs the same styled components as single-file components into your code, where you own them:

```bash
npx shadcn-vue@latest add https://raw.githubusercontent.com/p2-inc/native-apps/main/web/registry-vue/public/r/keycloak-sign-in.json
npx shadcn-vue@latest add https://raw.githubusercontent.com/p2-inc/native-apps/main/web/registry-vue/public/r/keycloak-account.json
```

`@/components/keycloak-sign-in` then has `SignIn`, `SignUp`, `ResetPassword`, `StepUp`, `RequiredAction` and `StepUpDialog` as shadcn-vue cards and dialogs, and `@/components/keycloak-account` has `Profile`, `Credentials`, `Sessions` and `OrganizationSwitcher`, on the `createKeycloak` plugin. They take the shadcn/ui registry's props in Vue's idioms (`result`, `saved`, `changed` and `switched` events, a `#footer` slot, `class`) and use the package's composables, so the flow still comes from Keycloak. See [the registry's README](../web/registry-vue/README.md).

## Try it

```bash
cd keycloak-native-auth && mvn -DskipTests -DskipITs package
cd demo && docker compose up --wait
cd ../../web && pnpm install && pnpm --filter keycloak-web-demo dev
```

Open `http://localhost:5173` (React), `http://localhost:5173/elements.html` (web components), `http://localhost:5173/shadcn.html` (the shadcn registry), `http://localhost:5173/shadcn-vue.html` (the shadcn-vue registry) or `http://localhost:5173/vue.html` (the Vue components) and sign in as `alice` / `alice-password` (TOTP from `./scripts/walkthrough.sh`). For the step-up demo against the resource server, start the app with `VITE_KEYCLOAK_CLIENT_ID=demo-web-stepup`: `alice` signs in with her password, and "Transfer (needs level 2)" asks for the TOTP. The selector at the bottom of the React demo turns on the SSO cookie session (client `demo-web-sso`, in `fetch`, `redirect` or `popup` mode); after signing in, the page shows the outcome and "Account console" opens Keycloak's account console already signed in. With the demo on `http://localhost:5173` and Keycloak on `http://localhost:8080` the two are the same site, so `fetch` sets the cookie; open the demo as `http://127.0.0.1:5173` (and add that origin to `demo-web-sso`) to see `cross_site_blocked` in Safari and the popup fallback.
