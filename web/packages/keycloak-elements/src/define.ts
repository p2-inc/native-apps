import { KcCredentials, KcOrganizationSwitcher, KcProfile, KcSessions } from './account';
import { KcRequiredAction, KcResetPassword, KcSignIn, KcSignUp, KcStepUp } from './login';
import { KcSignedIn, KcSignedOut } from './visibility';

/** The custom elements and their tag names. */
export const elements = {
  'kc-sign-in': KcSignIn,
  'kc-sign-up': KcSignUp,
  'kc-reset-password': KcResetPassword,
  'kc-step-up': KcStepUp,
  'kc-required-action': KcRequiredAction,
  'kc-profile': KcProfile,
  'kc-credentials': KcCredentials,
  'kc-sessions': KcSessions,
  'kc-organization-switcher': KcOrganizationSwitcher,
  'kc-signed-in': KcSignedIn,
  'kc-signed-out': KcSignedOut,
} as const;

/** Defines every element not defined yet (importing the package does it). */
export function defineElements(registry: CustomElementRegistry = customElements): void {
  for (const [name, constructor] of Object.entries(elements)) {
    if (registry.get(name) === undefined) registry.define(name, constructor);
  }
}

declare global {
  interface HTMLElementTagNameMap {
    'kc-sign-in': KcSignIn;
    'kc-sign-up': KcSignUp;
    'kc-reset-password': KcResetPassword;
    'kc-step-up': KcStepUp;
    'kc-required-action': KcRequiredAction;
    'kc-profile': KcProfile;
    'kc-credentials': KcCredentials;
    'kc-sessions': KcSessions;
    'kc-organization-switcher': KcOrganizationSwitcher;
    'kc-signed-in': KcSignedIn;
    'kc-signed-out': KcSignedOut;
  }
}

if (typeof customElements !== 'undefined') defineElements();
