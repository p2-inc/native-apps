import type { HTMLAttributes } from 'vue';
import type { LoginStrings } from '@p2-inc/keycloak-web';

/** The props every account widget takes. */
export interface AccountWidgetProps {
  /** Replaces some strings for this widget only. */
  strings?: Partial<LoginStrings>;
  /** Heading of the widget; `null` hides it. */
  title?: string | null;
  description?: string;
  /** Formats dates (epoch milliseconds). Default: the browser's locale. */
  formatDate?: (epochMillis: number) => string;
  class?: HTMLAttributes['class'];
}

export interface CredentialsProps extends AccountWidgetProps {
  /** Seconds since sign-in after which removing a credential first asks the user to confirm it's them. Default 300. */
  maxAuthAge?: number;
  /** Credential types to leave out (`['password']`, …). */
  hiddenTypes?: string[];
  /** The label of a passkey added here. Default: Keycloak names it after the authenticator. */
  passkeyLabel?: string;
}

export interface OrganizationSwitcherProps {
  strings?: Partial<LoginStrings>;
  class?: HTMLAttributes['class'];
}

export type CredentialTask =
  | { kind: 'remove'; id: string; name: string }
  | { kind: 'rename'; id: string; label: string }
  | { kind: 'action'; alias: string; title: string }
  | { kind: 'passkey' };
