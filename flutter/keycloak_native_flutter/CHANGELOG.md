## 0.6.0-dev

- No changes to the plugin yet.

## 0.5.0

- Application-initiated actions (spec/21): `Authentication.requiredAction(alias, maxAge:)` (a step-up with `kc_action`, e.g. `UPDATE_PASSWORD` for a "Change password" button), `LoginParameters.kcAction`, `KcActionStatus` on `AuthorizedStep` and `NativeLoginAuthorized`.
- Organizations (spec/03 §4.20): the `organization_select` challenge type (`OrganizationSelectChallenge` with `organizations` and `activeId`, `OrganizationOption`), the answer `ChallengeAnswer.organizationSelect`, the error code `invalid_organization`, `LoginParameters.accountHint` (sent as `account_hint`), and the default `OrganizationSelectScreen` in English and German. The example app lists `demo-native-org`.
- Magic link (spec/03 §4.21): the `magic_link` challenge type (`MagicLinkChallenge` with `sent`, `status`, `emailMasked`, `pollInterval`, `expiresAt`, `resendAllowedAt`, `isPending` and `isExpired`), the answers `ChallengeAnswer.magicLinkSend` (`action=resend`) and `ChallengeAnswer.magicLinkPoll` (`action=poll`), the `expired` and `resend_too_soon` codes documented for it, and the default `MagicLinkScreen` (send, then one poll per round trip on `poll_interval`, Check now, Send another link with the resend countdown) with "Email me a sign-in link" in "Try another way", in English and German. The example app lists `demo-native-magic-link`.
- `update_password`: `UpdatePasswordChallenge.logoutOtherSessions` and the answer's `logoutOtherSessions`; the default screen offers "Sign out of other devices" and, when the app asked for the change, Cancel (English and German).

## 0.4.0

- PIN (spec/20): the `pin` and `pin_setup` challenge types (`PinChallenge`, `PinSetupChallenge`, `Challenge.isLocked`), the answers `ChallengeAnswer.pin` and `ChallengeAnswer.pinSetup`, the error codes `credential_locked`, `pin_mismatch`, `invalid_format` and `weak_pin`, and the default `PinScreen` and `PinSetupScreen` with a numeric keypad, in English and German.

## 0.3.0

- Every challenge type and required action has a default screen; German strings (spec/18 phase B).
- Passkeys and passkey registration answered natively, saved passwords, `continueAfterTokenChallenge` (phase C).
- Push MFA: enrollment in-app and mid-flow, `PushApprovalsView` with number match, provider updates, key rotation, lockout (phase D).
- The flow log (`observeFlow`, `KeycloakNative.flowLog`).
- First slice (spec/18 phase A): configure, login and step-up flows, `username`, `password` and `totp` default widgets, the browser fallback, stored credentials with refresh and logout, over the iOS and Android SDKs.
