/*
 * The sign-in challenges of @p2-inc/keycloak-web-vue-components, styled with shadcn-vue. These files are
 * yours: change the markup, the classes and the copy. The flow logic stays in the package (`useLogin`,
 * `LoginController`), so Keycloak can change the flow without a release of your app.
 */
import type { Component } from 'vue';
import type { ChallengeComponents } from '@p2-inc/keycloak-web-vue-components';
import CaptchaChallenge from './CaptchaChallenge.vue';
import MagicLinkChallenge from './MagicLinkChallenge.vue';
import OrganizationSelectChallenge from './OrganizationSelectChallenge.vue';
import OtpChallenge from './OtpChallenge.vue';
import PasskeyChallenge from './PasskeyChallenge.vue';
import PasskeyRegistrationChallenge from './PasskeyRegistrationChallenge.vue';
import PasswordChallenge from './PasswordChallenge.vue';
import PinChallenge from './PinChallenge.vue';
import PinSetupChallenge from './PinSetupChallenge.vue';
import PushChallenge from './PushChallenge.vue';
import RecoveryCodeChallenge from './RecoveryCodeChallenge.vue';
import RegistrationChallenge from './RegistrationChallenge.vue';
import TermsChallenge from './TermsChallenge.vue';
import TotpChallenge from './TotpChallenge.vue';
import UnsupportedChallenge from './UnsupportedChallenge.vue';
import UpdatePasswordChallenge from './UpdatePasswordChallenge.vue';
import UsernameChallenge from './UsernameChallenge.vue';
import VerifyEmailChallenge from './VerifyEmailChallenge.vue';

export { default as ChallengeForm } from './ChallengeForm.vue';
export { default as NativeSelect } from './NativeSelect.vue';
export { default as PasswordHints } from './PasswordHints.vue';
export { default as SubmitButton } from './SubmitButton.vue';
export { default as TextField } from './TextField.vue';
export { useCountdown } from './useCountdown';
export {
  CaptchaChallenge,
  MagicLinkChallenge,
  OrganizationSelectChallenge,
  OtpChallenge,
  PasskeyChallenge,
  PasskeyRegistrationChallenge,
  PasswordChallenge,
  PinChallenge,
  PinSetupChallenge,
  PushChallenge,
  RecoveryCodeChallenge,
  RegistrationChallenge,
  TermsChallenge,
  TotpChallenge,
  UnsupportedChallenge,
  UpdatePasswordChallenge,
  UsernameChallenge,
  VerifyEmailChallenge,
};

/** One component per challenge type; `<SignIn :components="{ password: MyPassword }">` replaces some. */
export const challengeComponents: ChallengeComponents = {
  username: UsernameChallenge,
  password: PasswordChallenge,
  totp: TotpChallenge,
  otp: OtpChallenge,
  passkey: PasskeyChallenge,
  passkey_registration: PasskeyRegistrationChallenge,
  push: PushChallenge,
  push_enrollment: UnsupportedChallenge as Component,
  recovery_code: RecoveryCodeChallenge,
  update_password: UpdatePasswordChallenge,
  verify_email: VerifyEmailChallenge,
  terms: TermsChallenge,
  pin: PinChallenge,
  pin_setup: PinSetupChallenge,
  registration: RegistrationChallenge,
  organization_select: OrganizationSelectChallenge,
  magic_link: MagicLinkChallenge,
  captcha: CaptchaChallenge,
  select: UnsupportedChallenge as Component,
  unknown: UnsupportedChallenge as Component,
};
