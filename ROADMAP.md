# Roadmap

Where the project stands and what comes next. The design record behind it, including every decision and why it was taken, is in [`spec/`](spec/00-README.md); the detailed task list is [spec/10](spec/10-status-and-task-list.md). The project is below 1.0: any release may still change the protocol or the API.

## Done

- **Keycloak extensions** (Keycloak 26.4, 26.6 and 26.8): the challenge endpoint with step-up, browser fallback and DPoP binding; native username, password, TOTP, passkey (with enrollment on first login), recovery code and email/SMS one-time-code authenticators; native required actions for passkey registration, password update (with "sign out of other devices"), email verification, terms and push enrollment; application-initiated actions (`kc_action`, [spec/21](spec/21-application-initiated-actions.md)) with Keycloak's re-authentication rules, natively where a native variant exists and through the browser otherwise; push MFA with number matching on top of ba-itsys' [`keycloak-push-mfa-extension`](https://github.com/ba-itsys/keycloak-push-mfa-extension), with an APNs sender and in-app enrollment.
- **Protocol**: [spec/03](spec/03-protocol-spec.md), with recorded request/response transcripts that every client replays in its tests.
- **iOS SDK**: `KeycloakNativeCore`, `KeycloakNativePush` and `KeycloakNativeUI` (default SwiftUI screens, replaceable per challenge), password-manager support, and the demo app with UI tests.
- **Android SDK**: `core` (the login state machine, tokens, DPoP, credentials, the push protocol; replays the same transcripts as iOS), `android` (Credential Manager passkeys and saved passwords, Keystore keys and storage, the Auth Tab browser fallback), `ui` (default Jetpack Compose screens, replaceable per challenge, with password-manager support and the push approvals list), `push` (Firebase Cloud Messaging enrollment, approvals with number matching, token sync) and the demo app.
- **React Native module** (`react-native/keycloak-native-react-native/`): a TurboModule over both SDKs with a typed challenge model, default React screens for every challenge type, passkeys, saved passwords, push enrollment and approvals, and an Expo config plugin. React Native 0.84 and later.
- **Flutter plugin** (`flutter/keycloak_native_flutter/`): wraps both SDKs over Pigeon channels, with Dart challenge classes, a default widget for every challenge type, passkeys, saved passwords, push and the browser fallback. Flutter 3.35 and later.
- **Web SDK** (`web/`, [spec/22](spec/22-web-sdk.md)): `@p2-inc/keycloak-web` (the login state machine in the browser, DPoP with a non-extractable key, the refresh token in IndexedDB, passkeys with autofill, the popup fallback, RFC 9470 step-up for `fetch`) and `@p2-inc/keycloak-web-react` (unstyled components and hooks, every challenge type replaceable); CORS on the challenge endpoint for the client's Web Origins.
- **Registration and forgot password** ([spec/22 §2.1](spec/22-web-sdk.md)): `native_flow`, the `registration` challenge from the declarative user profile, the email-code reset; in the web, Kotlin and Swift SDKs with default screens on web, Android and iOS. React Native and Flutter next.
- **Account widgets** ([spec/22 phase 4](spec/22-web-sdk.md#3-phases)): `kc.account()` and `kc.organizations()`, and the React components `<Profile>`, `<Credentials>` (native passkey add, step-up before removing), `<Sessions>` and `<OrganizationSwitcher>`.
- **Web components** ([spec/22 phase 4](spec/22-web-sdk.md#3-phases)): `@p2-inc/keycloak-elements`, sign-in, registration, reset, step-up, actions and the account widgets as custom elements with a styled default, and a script-tag bundle.
- **Vue** ([web/packages/keycloak-web-vue-components](web/packages/keycloak-web-vue-components)): `@p2-inc/keycloak-web-vue` (a plugin and `useKeycloak()` for the auth state) and `@p2-inc/keycloak-web-vue-components`, the React components' sign-in, step-up, actions and account widgets as Vue components with the same markup, so the web components' theme styles them.
- **shadcn/ui registry** ([web/registry](web/registry)): styled copies of the sign-in and account components that `npx shadcn add` installs into an app, on Base UI or Radix.
- **shadcn-vue registry** ([web/registry-vue](web/registry-vue)): the same components as Vue single-file components that `npx shadcn-vue add` installs into a shadcn-vue app.
- **Integration guides** for [iOS](docs/ios-integration.md), [Android](docs/android-integration.md), [React Native](docs/react-native-integration.md), [Flutter](docs/flutter-integration.md) and the [web](docs/web-integration.md).

## In progress

- **Real-device verification on Android**: passkeys and saved passwords behind a public hostname with `assetlinks.json`, the browser fallback, and real FCM delivery on a phone.
- **Publishing the wrappers**: the React Native module on npm as `@p2-inc/keycloak-native-react-native` (0.3.0 was published as `@phasetwo.io/keycloak-native-react-native`, now deprecated) and the Flutter plugin on pub.dev as `keycloak_native_flutter`, starting with 0.3.0.

## Next

- **Real-device verification on iOS**: passkeys behind a public hostname, real APNs delivery and the notification service extension. Everything so far ran on the simulator.
- **Push on multi-tenant Keycloak**: the push senders read one APNs key and one Firebase project from server configuration, so every realm on a Keycloak instance shares them. Apps from different organizations on one instance need a sender that takes its credentials from the realm or the client.
- **Hardening for 1.0**: app attestation as client authentication (`client_attestation_required`), rate limiting at the challenge endpoint, a risk-evaluation hook, custom event types and metrics, a security review against [spec/07](spec/07-security-considerations.md), and a load test.
- **Distribution**: from 0.3.0 the Android libraries are on Maven Central, and each release still attaches them as a zipped Maven repository.
- **Upstream to ba-itsys**: a Java 21 build, the programmatic enrollment service, the APNs sender, and a challenge issuer for non-HTML authenticators.

## Web SDK, next ([spec/22](spec/22-web-sdk.md#3-phases))

- **Magic link, captcha and organization selection** as challenges in every SDK.
- **SSO cookie session**: a client setting that also signs the user in to Keycloak's browser session.
- **Later**: a backend-for-frontend adapter.

## Later

- Native SSO between several first-party apps (OpenID Native SSO) instead of repeating the login per app.
- Account-console support for listing and removing native devices (push credentials, DPoP-bound sessions).
- Publishing the challenge profile as an Internet-Draft profile of OAuth 2.0 for First-Party Applications.
- Optional: completion-handler and Combine variants of the iOS API, and the well-known `authorization_challenge_endpoint` override.

## Not planned for native screens

TOTP enrollment, recovery-code generation and social/identity-provider login stay on Keycloak's own pages in the browser.
