# 22 — Web SDK and drop-in components

**Status:** phases 1–3 implemented (27 November 2026), phase 6 implemented (3 December 2026, §6); the state of the other phases is in §3.
**Audience:** implementers of the web packages and the server changes they need.

The browser becomes a fifth client of the challenge protocol (spec/03): the same `/native-auth/challenge` endpoint, the same challenge types and the same recorded transcripts as the iOS, Android, React Native and Flutter SDKs. A single-page app signs users in with its own screens, with no redirect to Keycloak, unless the flow reaches a step that has no native variant; then a popup carries it.

## 1. Decisions

| # | Decision | Why |
| --- | --- | --- |
| D1 | The web SDK lives in this repository under `web/` (npm workspaces), with the native SDKs, transcripts, CI and release line. | Every client here is a first-party app of the same protocol; one repository keeps the contract and its clients together. |
| D2 | Packages: `@p2-inc/keycloak-web` (framework-free core), `@p2-inc/keycloak-web-react` (hooks and unstyled components), later `@p2-inc/keycloak-elements` (web components with a styled default, also as a script-tag bundle). No separate vanilla-JS UI library. | One state machine (`LoginController`) behind every renderer; web components already work in plain HTML. |
| D3 | Licenses: SDKs and components Apache-2.0, new server modules ELv2, as for the native SDKs. | The split the native SDKs use (repository PR #22). |
| D4 | Tokens: access token, ID token and post-login `auth_session` in memory, as oidc-spa keeps them. The refresh token (and the post-login `auth_session`) is persisted in IndexedDB so a reload keeps the session; DPoP binds it to a non-extractable WebCrypto key that is stored next to it. No backend-for-frontend in this work (phase 7, later). | A reload must not sign the user out, and an embedded login sets no Keycloak cookie to restore from (oidc-spa's way). A copied refresh token is useless off the page without the key. |
| D5 | CORS on `/native-auth/*` for the client's Web Origins (Keycloak's own rule, `+` and `*` included). Errors whose client is unknown are readable by origins of any native-auth client of the realm. No credentials: the endpoint uses no cookies. Metadata is readable from any origin. | A browser can only read responses the server allows; the error case keeps `invalid_session` from turning into a network error. |
| D6 | Passkeys from the SPA's origin need no server code: the origin goes in the realm's Passwordless policy extra origins (as for Android's `android:apk-key-hash`), and the RP ID must be a registrable suffix of the page's host. | Keycloak's WebAuthn validation already accepts extra origins (`WebClientIT`). |
| D7 | `redirect_to_web` opens a popup on the client's `native-auth.web-fallback-redirect-uri`, which must be on the SPA's origin; a full-page redirect is the fallback when popups are blocked. | Keeps the app's state; the popup opens inside the click so popup blockers allow it. |
| D8 | Step-up for resource servers: `kc.fetch` reads RFC 9470 `insufficient_user_authentication`, runs a step-up through a handler (`<StepUpBoundary>` in React) and retries once. | The native protocol already does step-up; the browser needs the glue. |
| D9 | Sign-out revokes a DPoP-bound refresh token instead of calling the logout endpoint. | Keycloak (26.4–26.8) answers `invalid_grant: DPoP proof is missing` on `/logout` for a DPoP-bound refresh token even with a proof: `TokenManager.verifyRefreshToken` reads a session attribute only the token endpoint sets. Revocation with a proof ends the session. The native SDKs have the same gap (§5). |
| D10 | Server modules are installed on request (not in Phase Two's default image for now), independent of the hosted system. | Same as the native extensions today. |
| D11 | Registration and forgot password become native flows in every SDK (phase 3), with a popup to Keycloak's pages until they land. | They are the most common screens of a drop-in. |
| D12 | Account widgets use Keycloak's built-in account REST API, tested per supported Keycloak version; a versioned facade only if a release breaks it. | It exists and the account console uses it; it is undocumented, so the version matrix guards it. |
| D13 | Positioning: the FiPA draft (-04) calls browser use NOT RECOMMENDED. Redirect stays the default we recommend; embedded login is opt-in for first-party clients, with DPoP, per-session rate limits and a captcha step (phase 5) answering the draft's objections. | The draft has not caught up with first-party browser flows that Okta, Clerk, Ory, Descope and Hanko ship. |
| D14 | SSO cookie session (phase 6): opt-in on both sides, the client attribute `native-auth.web-sso-cookie` and the SDK option `ssoCookie`. The SDK trades the DPoP-bound post-login `auth_session` for a one-time code (XHR), and a top-level form POST from the app's origin sets `KEYCLOAK_IDENTITY` / `KEYCLOAK_SESSION` for the same user session (§6). | A cookie can only be set as first-party in a top-level navigation (third-party cookies are blocked); reusing the user session keeps one session and one logout. |
| D15 | Login CSRF is stopped by the browser's `Origin` header on the form POST (it must be the redirect URI's origin) plus a PKCE verifier that never leaves the page; the code itself is bound to the client, the user session and the redirect URI (§6.3). | An attacker can mint a code for their own session, but only a page on the app's origin can make the victim's browser post it. |
| D16 | With the SSO cookie session on, sign-out ends the whole Keycloak session (`POST /native-auth/sso-cookie/logout`, backchannel logout of every client), not only the app's client session (§6.6). | Revoking the refresh token removes only the app's client session; once another app joined through the cookie, the browser would stay signed in on a shared computer. |

## 2. What phase 1–2 delivered

Server (`native-auth-endpoint`): `WebCors` (preflight on every `/native-auth/*` path, origin check per client or realm), the metadata readable from any origin, `ChallengeFlowDriver.requestClient()`. `WebClientIT` covers preflight, a full browser-origin login, a refused origin, an error without a known client, and a passkey registered and used from the SPA's origin. The demo realm gains clients `demo-web` and `demo-web-stepup` (the step-up flow) for `http://localhost:5173`, and the demo resource server answers browsers (CORS).

Core (`@p2-inc/keycloak-web`): the challenge model (shared with the React Native module's TypeScript model), `NativeLoginFlow`, `Authentication` (`startLogin`, `stepUp`, `requiredAction`, `continueAfterTokenChallenge`), `Tokens`, `CredentialsManager` (memory plus IndexedDB refresh token, refreshes serialized across tabs with the Web Locks API, a `BroadcastChannel` sharing sign-in, refresh and sign-out between tabs), `DPoPSigner` (non-extractable ES256 key, nonces per origin), `BrowserPasskeyPlatform` (with conditional mediation for passkey autofill), `PasskeyRegistrationClient` (§6), `WebFallback` (popup or redirect), `kc.fetch` (DPoP proofs with `ath`, refresh on `invalid_token`, RFC 9470 step-up), and `LoginController`, the UI-agnostic state machine (push polling, passkey autofill, fallback).

React (`@p2-inc/keycloak-web-react`): `KeycloakProvider` (restores the session and finishes a full-page fallback on mount), `useKeycloak`, `useLogin`, `<SignIn>`, `<StepUp>`, `<RequiredAction>`, `<StepUpBoundary>`, and a default component per challenge type, each replaceable through `components`. Unstyled: semantic HTML with `data-kc-part` hooks and the right `autocomplete` values for password managers and one-time codes.

Tests: the core replays the transcripts with the same matching rules as `MockTransport.kt` / `MockTransport.swift`; React components run in jsdom against the same transcripts. Verified by hand in Chromium against the compose stack: password + TOTP login, reload restore, `max_age=0` step-up, `kc_action` cancel, RFC 9470 step-up to acr 2 against the demo resource server, passkey registration and sign-in with a virtual authenticator, the popup fallback for a non-native required action, and sign-out revoking the session.

## 2.1 What phase 3 delivered

Protocol (spec/03 §2.1, §4.19): the initial parameter `native_flow` (`login`, `registration`, `reset_credentials`; `prompt=create` also means registration), metadata `flows_supported`, and the `registration` challenge. "Forgot password" needs no new challenge type: it is `username`, then the emailed code as `otp`, then `update_password`, which every SDK already renders.

Server: module `native-auth-registration` with `native-registration` (the realm's declarative user profile for registration, labels resolved through the login theme, Keycloak's validators and password policy, `invalid_profile` with `field_errors`, the user created and the flow continuing into required actions) and `native-reset-credentials` (username or email, a code through the email OTP sender, then Update Password natively, the user signed in; an unknown, disabled or email-less account looks the same and no code matches). The flows are chosen by `native-auth.registration-flow-alias` / `native-auth.reset-credentials-flow-alias` (client, then realm, then `native-registration` / `native-reset-credentials`) and need the realm's "User registration" / "Forgot password" switches. The demo realm has both flows and both switches on. `RegistrationIT` (6 tests, recorded as transcripts): metadata, field errors, registration, reset with the code from mailpit, an unknown account, an unknown `native_flow`.

SDKs: `LoginParameters.flow` and the `registration` model and answer in the web, Kotlin and Swift cores (Kotlin and web replay the RegistrationIT transcripts); default registration screens for the web (`<SignUp>`, plus `<ResetPassword>` and links in `<SignIn>` driven by `flows_supported`), Compose and SwiftUI. Verified in Chromium: an account created from `<SignIn>` → "Create an account", then "Forgot password?" with the code from mailpit and a sign-in with the new password.

Not yet: the React Native and Flutter wrappers (their native bridges need `flow` and the `registration` answer; until then they show `registration` as unsupported), and a reset email of its own (the reset reuses the one-time-code email).

## 3. Phases

1. **Spike** — done.
2. **Web SDK 0.x** — done (popup fallback, step-up, `kc_action`, DPoP, IndexedDB).
3. **Registration and forgot password** — done, see §2.1.
4. **Account widgets and web components.** `kc.account()` over `/realms/{realm}/account` (profile with user-profile metadata, credentials, sessions and devices, linked accounts), keycloak-orgs' user endpoints and the active-organization API; React components `<Profile>`, `<Credentials>`, `<Sessions>`, `<OrganizationSwitcher>`; `@p2-inc/keycloak-elements` (`<kc-sign-in>`, `<kc-profile>`, `<kc-credentials>`, `<kc-sessions>`) with a styled default themed by CSS custom properties and `::part()`, inputs in the light DOM; a shadcn registry with styled copies. Gate: the dashboard or a customer uses them. *Status: the account and organizations clients, the four React components and `@p2-inc/keycloak-elements` are built and tested against recorded responses (`AccountIT`). The elements render in the light DOM rather than in a shadow root: password managers, autofill and passkey autofill need the inputs in the document, and with every part in the light DOM the `data-kc-part` hooks and the page's CSS style them, so `::part()` is not needed; the default theme sits in a cascade layer with zero-specificity selectors. The shadcn registry (`web/registry`, items `keycloak-sign-in` and `keycloak-account`) installs styled copies built on the package's hooks; it is served from the repository (GitHub raw URLs), typechecked and tested in CI, and checked by installing into fresh Base UI and Radix shadcn apps.*
5. **Extensions** in every SDK: `magic_link` (wait-and-poll like push, approved by the magic-link continuation mechanism; optional link back to the app with a one-time token), `captcha` (Turnstile through keycloak-bot-protection, verified before the username step), `organization_select` (keycloak-orgs). Gate: bot-protection review of the public endpoint.
6. **SSO cookie session.** A client setting (`native-auth.web-sso-cookie`) that, when on, lets the SDK trade its post-login `auth_session` for a one-time code and set Keycloak's browser SSO cookie through a top-level navigation or the popup, so the user is also signed in to other apps, the account console and the browser fallback. Off, the IndexedDB refresh token alone keeps the session. *Status: implemented, see §6.*
7. **BFF adapter, later.** Tokens server-side behind an httpOnly cookie, for customers that want no tokens in JavaScript.

## 4. Configuration for a web client

- A public OpenID Connect client with the standard flow, PKCE S256 and `native-auth.enabled=true`.
- **Web Origins**: the SPA's origin (or `+` for the redirect URIs' origins).
- **Redirect URIs** and the attribute `native-auth.web-fallback-redirect-uri`: an exact URI on the SPA's origin for the popup fallback (`/callback.html` in the demo).
- Passkeys: the SPA's origin in the realm's **Passwordless policy → Extra origins**; the policy's RP ID a registrable suffix of the SPA's host (`example.com` for `app.example.com` and `auth.example.com`).
- Optional: `native-auth.flow-alias` for a web-specific flow.
- Optional: `native-auth.web-sso-cookie=true` for the SSO cookie session (§6); it needs the exact `native-auth.web-fallback-redirect-uri` above, which must also be one of the client's redirect URIs.

## 5. Found along the way

- **Native SDKs: sign-out leaves DPoP-bound sessions alive.** `Tokens.logout` in the Kotlin and Swift cores sends no proof, and Keycloak refuses a DPoP-bound refresh token on `/logout` even with one (D9). `CredentialsManager.logout()` logs the failure and clears local state, so the Keycloak session stays until it expires. Fix: revoke DPoP-bound refresh tokens with a proof, as the web SDK does.
- **The popup fallback asks for the password again.** The embedded login sets no browser cookie, so Keycloak's pages start a fresh login. Phase 6 removes the second sign-in for clients with the SSO cookie session on (§6.5); with it off, the fallback still asks.

## 6. Phase 6: the SSO cookie session

**Status:** implemented 3 December 2026. Server: `SsoCookieEndpoint` in `native-auth-endpoint`, `SsoCookieIT` (7 tests, recorded). Web SDK: the `ssoCookie` option, `SsoCookie`, `kc.setSsoCookie()`, replay tests over the `SsoCookieIT` transcripts. Native SDKs: no change (§6.8).

### 6.1 What it does

An embedded login creates a Keycloak user session but no browser cookie: the app is signed in, Keycloak's own pages are not. With `native-auth.web-sso-cookie=true` on the client and `ssoCookie: 'redirect' | 'popup'` in the SDK, the SDK makes the browser carry Keycloak's `KEYCLOAK_IDENTITY` and `KEYCLOAK_SESSION` cookies for the **same** user session as its tokens. The user is then signed in to the realm's other browser apps (they join the session with `prompt=none` or without a prompt), the account console, and the browser fallback. Off, nothing changes: the endpoints refuse the client and the SDK sends nothing.

### 6.2 The one-time code

`POST /realms/{realm}/native-auth/sso-cookie/code`, form `client_id`, `auth_session` (post-login), `code_challenge`, `code_challenge_method=S256`, the `DPoP` proof the SDK sends everywhere. CORS as on the challenge endpoint (D5). The server:

- refuses a client without `native-auth.enabled` (`401 invalid_client`), with the setting off or without an exact web fallback redirect URI that is also a registered redirect URI (`403 unauthorized_client`);
- decodes the `auth_session` and requires the post-login shape, the same client, the same DPoP key when the session is bound (spec/03 §8), a valid user session and an enabled user, else `400 invalid_session` (exactly what a step-up would refuse);
- requires an S256 challenge (`400 invalid_request`);
- stores `{client, user session, challenge, redirect URI}` under a random code in Keycloak's single-use object store for the realm's access code lifespan (60 s by default), and answers `200 {"sso_code", "expires_in", "cookie_endpoint", "redirect_uri"}`.

The code is single use (`SingleUseObjectProvider.remove`, cluster-wide), short-lived, bound to the client, the user session and the redirect URI, and useless without the verifier, which stays in the page. Minting it needs the post-login `auth_session` and, for a DPoP-bound session (the SDK's default), the non-extractable key: a stolen `auth_session` alone buys nothing.

### 6.3 Setting the cookie, and login CSRF

The browser posts a form to `POST /realms/{realm}/native-auth/sso-cookie` in a top-level navigation (the page itself or the popup): `client_id`, `sso_code`, `code_verifier`, `redirect_uri`, optional `state` (at most 512 characters) and optional `request_uri` (§6.5). In this order:

1. Unknown client, or `redirect_uri` not exactly the client's web fallback redirect URI (which must also pass Keycloak's redirect URI check): Keycloak's error page, no redirect. Nothing ever goes back to a URI the client did not register exactly, as for `redirect_to_web`.
2. Setting off: back to the redirect URI with `error=unauthorized_client`.
3. **`Origin` must equal the redirect URI's origin** (scheme, host and port as a browser serializes them; a missing header or `null` is refused): `error=access_denied`. Checked before the code is touched.
4. The code is removed from the store (so a failed attempt burns it): unknown, expired, used, or issued for another client or redirect URI → `error=invalid_grant`.
5. `S256(code_verifier)` must equal the stored challenge (constant-time comparison) → else `invalid_grant`.
6. The user session must still be valid and the user enabled → else `invalid_grant`.
7. `AuthenticationManager.createLoginCookie(session, realm, user, userSession, …)` sets both cookies for the stored user session: no new user session and no new client session. `303` to `redirect_uri?sso_cookie=set&state=…`.

Why an attacker cannot plant their own session in a victim's browser (login CSRF): the attacker can sign in to the app with their own account and mint a code for their own session, and they know its verifier. What they cannot do is make the victim's browser post it with the app's `Origin`: a browser sets `Origin` on every cross-origin form POST and a page cannot override it, so a form on the attacker's site arrives with the attacker's origin (or `null` from a sandboxed frame or a data URL) and is refused before the code is used. A GET link carries no `Origin`, which is why the endpoint is POST-only. What remains is an attacker who can run script on the app's own origin, who has already won (they hold the user's tokens).

Why a leaked code is useless: it is bound to a verifier that never leaves the page that minted it and is posted only to Keycloak; the cookie step also requires the app's origin. A leaked post-login `auth_session` alone cannot mint a code for a DPoP-bound session (the proof needs the non-extractable key). A session without DPoP (`dpop: 'disabled'`) gets no code by default (`invalid_dpop_proof`), so a stolen `auth_session` alone never yields a browser session. A client can allow it with `native-auth.web-sso-cookie-allow-without-dpop=true`; a stolen unbound `auth_session` can already get tokens through a step-up without factors (spec/03 §5), so that adds no new power, but the default keeps the stricter rule.

`state` is chosen by the SDK, kept in `sessionStorage` (redirect) or memory (popup) and checked on return; it correlates the return with the request, it is not the CSRF defense.

If the browser already carries a cookie of another session (another user signed in through Keycloak's pages earlier), it is replaced: the user who just signed in to the app explicitly is the one the browser is signed in as, as when Keycloak's own login page switches users.

### 6.4 Top-level navigation or popup

- `redirect`: after a login, registration or password reset driven by `LoginController` (every SDK component), once `onResult` has run, the page posts the code itself. Keycloak sets the cookie and sends the browser to the web fallback redirect URI (`/callback.html` in the demo), whose page hands the URL to the app; `handleRedirectCallback()` (called by `KeycloakProvider`, the elements and the Vue plugin) recognizes the return by its `state`, puts back the URL the user was on, and restores the session from the IndexedDB refresh token. It reloads the SPA once after each login, so it needs a persistent store: with `storage: 'memory'` the SDK warns and does not navigate.
- `popup`: no navigation of the page. A popup opens only while the login click still counts as user activation (`navigator.userActivation`), which is the case for a quick password login but not after a passkey prompt or a push approval; otherwise the cookie waits for the browser fallback (§6.5) or for `kc.setSsoCookie({ mode: 'popup' })` from a click (an "Open the account console" button). The popup posts the code, lands on the callback page and closes.
- Neither mode runs after a step-up or an app-initiated action: they keep the user session, so a cookie set earlier stays valid. A login that finished in Keycloak's pages (the browser fallback) already has Keycloak's own cookie.

Recommendation implemented: `redirect` when a reload after sign-in is acceptable (most apps restore their state from the URL), `popup` when it is not. The default stays `off`.

### 6.5 The browser fallback of a signed-in user

A step-up or an app-initiated action that ends in `redirect_to_web` (spec/21: `UPDATE_PROFILE`, `CONFIGURE_TOTP`, …) belongs to a signed-in user. With the setting on, the SDK mints a code with the step-up's post-login `auth_session` and posts it to `/native-auth/sso-cookie` with the pushed request's `request_uri`; after setting the cookie the server answers `303` to `authorization_endpoint?client_id=…&request_uri=…` (built by the server, so no open redirect), where Keycloak's cookie authenticator signs the user in and goes straight to the action. When the cookie step fails (a used code, another origin), the navigation still continues to the authorization endpoint and Keycloak asks for the password as before. This works in the popup (prepared inside the click) and in the full-page fallback, and also after a reload or when the app never set the cookie. A fallback during a fresh login has no user session yet, so it still asks.

### 6.6 Sign-out

`POST /realms/{realm}/native-auth/sso-cookie/logout`, form `client_id`, `auth_session`, the DPoP proof: same checks as §6.2, then `AuthenticationManager.backchannelLogout` ends the user session with every client in it (backchannel logout to the clients that registered one) and answers `204`. `kc.signOut()` calls it first when `ssoCookie` is not `off`, then revokes the refresh token as before (D9). Revocation alone is not enough here: Keycloak's revocation endpoint removes only the app's client session and keeps the user session while another client is in it, so after an app joined through the cookie the browser would stay signed in. The browser keeps a stale `KEYCLOAK_IDENTITY`; Keycloak ignores it once the session is gone and expires it on the next visit. The reverse also holds: signing out in another app or the account console ends the shared session, and the SDK's next refresh fails with `reauthentication_required`.

### 6.7 Events and Keycloak versions

Events: the cookie step logs `CODE_TO_TOKEN` (detail `native_sso_cookie=cookie`, the user, session and client, `code_id` as a hash prefix) or `CODE_TO_TOKEN_ERROR` with Keycloak's error (`illegal_origin`, `invalid_code`, `pkce_verification_failed`, `session_expired`, `not_allowed`, `invalid_redirect_uri`, `client_not_found`); a refused mint logs `CODE_TO_TOKEN_ERROR` (detail `native_sso_cookie=code`); the logout logs `LOGOUT` / `LOGOUT_ERROR` (detail `native_sso_cookie=logout`). A successful mint logs nothing, like an issued challenge.

Keycloak 26.4, 26.6 and 26.8 (the CI matrix): every API used has the same signature in all three, so there is no compatibility shim. Public SPI: `SingleUseObjectProvider`, `UserSessionProvider`, `EventBuilder`. Internal (`keycloak-services`, spec/08 R2; `SsoCookieEndpoint` is the seventh class allowed to use them): `AuthenticationManager.createLoginCookie`, `isSessionValid` and the seven-argument `backchannelLogout`, `RedirectUtils.verifyRedirectUri`, `ErrorPage.error`, `OIDCLoginProtocolService.authUrl`. Verified locally: the whole IT suite on 26.8.1, and `SsoCookieIT` on 26.4.5 and 26.6.4 with the JARs built against 26.8.1; CI runs the matrix.

### 6.8 Limits and what did not change

- Native SDKs: unchanged. A native app's browser is the system browser (ASWebAuthenticationSession, Custom Tabs), which has its own cookie jar and Keycloak cookies of its own; the setting and the endpoints are for browser clients. A native client with the setting on could call the endpoints, but nothing in its world would carry the cookie.
- The cookie lives as long as the user session: Keycloak's `createLoginCookie` makes it a browser-session cookie unless the session is remember-me, which a native login never is.
- The cookies carry Keycloak's own attributes (as after a login on Keycloak's page); they are set in a top-level navigation, so third-party cookie blocking does not apply.
- The navigations are not part of the recorded transcripts (the SDK does not read their responses); `SsoCookieIT` drives them with an HTTP client that keeps cookies and sends `Origin`, and the web SDK's DOM tests check the form it posts.
