import type { HTMLAttributes } from 'vue';
import type { LoginParameters, LoginStrings } from '@p2-inc/keycloak-web';
import type { ChallengeComponents } from '@p2-inc/keycloak-web-vue-components';

/** The props of every sign-in card (`<SignIn>`, `<SignUp>`, `<ResetPassword>`, `<StepUp>`, `<RequiredAction>`). */
export interface LoginCardProps {
  /** Heading; defaults to "Sign in", or the view's own title. `null` hides it. */
  title?: string | null;
  /** Replaces some strings for this component only. */
  strings?: Partial<LoginStrings>;
  /** Replaces the component of some challenge types. */
  components?: Partial<ChallengeComponents>;
  /** Run the passkey prompt as soon as a passkey is offered. */
  autoSelectPasskey?: boolean;
  /** Offer discoverable passkeys in the username field's autofill. Default `true`. */
  passkeyAutofill?: boolean;
  /** Show a cancel button. Default: on for step-ups and actions, off for a sign-in. */
  showCancel?: boolean;
  /** Render the content without the card around it (inside a dialog, or your own layout). */
  bare?: boolean;
  class?: HTMLAttributes['class'];
}

/** `withDefaults` for {@link LoginCardProps}: unset booleans stay `undefined` (Vue would make them `false`). */
export const loginCardDefaults = { autoSelectPasskey: undefined, passkeyAutofill: undefined, showCancel: undefined, bare: false } as const;

/** The {@link LoginCardProps} of a view's props, to pass on to the card. */
export function cardProps(props: LoginCardProps): LoginCardProps {
  return {
    title: props.title,
    strings: props.strings,
    components: props.components,
    autoSelectPasskey: props.autoSelectPasskey,
    passkeyAutofill: props.passkeyAutofill,
    showCancel: props.showCancel,
    bare: props.bare,
    class: props.class,
  };
}

export const withParameters = (parameters: LoginParameters | undefined) => (parameters ? { parameters } : {});
