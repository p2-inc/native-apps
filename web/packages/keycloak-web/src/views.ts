import type { AccountProfile, CredentialType, Device, KeycloakMessage, ProfileAttributeMetadata } from './account';
import { NativeAuthError } from './errors';
import type { LoginPhase } from './loginController';
import type { Challenge } from './model';
import { errorMessage, keycloakMessage, type LoginStrings } from './strings';

/*
 * What the renderers share (spec/22): the React components (`@p2-inc/keycloak-web-react`) and the
 * web components (`@p2-inc/keycloak-elements`) draw the same views from the same state, so the
 * decisions behind a view (which alternatives to offer, which profile fields to send, how to name
 * a device) live here once.
 */

/** A challenge's error with the attempts left, if the server said. */
export function challengeError(strings: LoginStrings, challenge: Challenge): string | undefined {
  const base = errorMessage(strings, challenge.error?.code, challenge.error?.message);
  const remaining = challenge.retry?.remaining;
  if (base !== undefined && remaining !== undefined) return `${base} ${strings.attemptsLeft(remaining)}`;
  return base;
}

/** What to show when the login ended with an error (the server's `error_description` when it sent one); `undefined` otherwise. */
export function failureMessage(strings: LoginStrings, phase: LoginPhase): string | undefined {
  if (phase.kind !== 'finished' || phase.result.kind !== 'failed') return undefined;
  const error = phase.result.error;
  return errorMessage(strings, error.code, error.errorDescription);
}

/**
 * Whether "Forgot password?" and "Create an account" belong on this screen: while the flow starts
 * and on the screens that identify the user (username, password, passkey), not on later steps such
 * as choosing an organization or waiting for an emailed link.
 */
export function showsAccountLinks(phase: LoginPhase): boolean {
  if (phase.kind === 'starting') return true;
  return phase.kind === 'challenges' && ACCOUNT_LINK_TYPES.has(phase.selected.type);
}

const ACCOUNT_LINK_TYPES: ReadonlySet<string> = new Set(['username', 'password', 'passkey']);

/** The other entries of the set ("Try another way"): supported ones, without the passkey a username field already offers. */
export function alternativeChallenges(phase: LoginPhase): Challenge[] {
  if (phase.kind !== 'challenges') return [];
  const combined = phase.selected.type === 'username';
  return phase.challenges.filter((c) => c !== phase.selected && c.supported && !(combined && c.type === 'passkey'));
}

/** `autocomplete` for well-known user-profile attributes, so browsers and password managers fill them. */
export function attributeAutocomplete(name: string): string | undefined {
  return ATTRIBUTE_AUTOCOMPLETE[name];
}

const ATTRIBUTE_AUTOCOMPLETE: Record<string, string> = {
  username: 'username',
  email: 'email',
  firstName: 'given-name',
  lastName: 'family-name',
  phoneNumber: 'tel',
  locale: 'language',
};

/** The `<input type>` of a user-profile attribute (`html5-tel` → `tel`, `email` → `email`). */
export function attributeInputType(inputType: string | undefined, name: string): string {
  if (inputType?.startsWith('html5-')) return inputType.slice('html5-'.length);
  if (name === 'email') return 'email';
  return 'text';
}

/** How a profile attribute is edited. */
export function profileFieldKind(m: ProfileAttributeMetadata): 'input' | 'textarea' | 'select' | 'multiselect' {
  if (m.inputType === 'textarea') return 'textarea';
  const select = m.inputType === 'select' || m.inputType === 'multiselect' || (m.inputType === undefined && m.options.length > 0);
  if (!select) return 'input';
  return m.inputType === 'multiselect' || m.multivalued ? 'multiselect' : 'select';
}

const ROOT_ATTRIBUTES = ['username', 'email', 'firstName', 'lastName'] as const;

/** Every attribute's values, the root ones (`email`…) included, keyed by attribute name. */
export function profileValues(profile: AccountProfile): Record<string, string[]> {
  const values: Record<string, string[]> = { ...profile.attributes };
  for (const name of ROOT_ATTRIBUTES) {
    const v = profile[name];
    values[name] = v === undefined ? [] : [v];
  }
  return values;
}

/** What `AccountClient.updateProfile` takes for `values` (from {@link profileValues} plus edits): the editable attributes only. */
export function profileUpdate(
  profile: AccountProfile,
  values: Record<string, string[]>
): { username?: string; email?: string; firstName?: string; lastName?: string; attributes?: Record<string, string[]> } {
  const attributes: Record<string, string[]> = {};
  for (const m of profile.metadata) {
    if (!m.readOnly && !(ROOT_ATTRIBUTES as readonly string[]).includes(m.name)) attributes[m.name] = values[m.name] ?? [];
  }
  const first = (name: string) => values[name]?.[0];
  return {
    ...(profile.username !== undefined && { username: first('username') ?? profile.username }),
    ...(first('email') !== undefined && { email: first('email') }),
    ...(first('firstName') !== undefined && { firstName: first('firstName') }),
    ...(first('lastName') !== undefined && { lastName: first('lastName') }),
    ...(Object.keys(attributes).length > 0 && { attributes }),
  };
}

/** Keycloak's messages for one field, resolved and joined; `undefined` without any. */
export function fieldMessage(strings: LoginStrings, messages: KeycloakMessage[] | undefined): string | undefined {
  return messages === undefined || messages.length === 0 ? undefined : messages.map((m) => keycloakMessage(strings, m.key, m.params)).join(' ');
}

/** A user-facing line for an error thrown by the account clients. */
export function describeError(strings: LoginStrings, error: unknown): string {
  if (error instanceof NativeAuthError) return errorMessage(strings, error.code) ?? error.code;
  return errorMessage(strings, 'network_error') ?? String(error);
}

/** Credential types added with the browser's own passkey dialog (`kc.registerNewPasskey`) instead of a required action. */
export const PASSKEY_CREDENTIAL_TYPES: ReadonlySet<string> = new Set(['webauthn-passwordless']);

/** The types worth listing: not hidden, and either with credentials or addable. */
export function visibleCredentialTypes(types: CredentialType[], hiddenTypes: readonly string[] = []): CredentialType[] {
  const hidden = new Set(hiddenTypes);
  return types.filter((t) => !hidden.has(t.type) && (t.credentials.length > 0 || t.createAction !== undefined));
}

/** Password-like types (one credential, changed through an action) offer "Change"; the others "Add", "Rename". */
export function isSingleCredentialType(type: CredentialType): boolean {
  return type.updateAction !== undefined && !type.removeable;
}

export type SessionEntry = { device: Device; session: Device['sessions'][number] };

/** Every session of every device, the current one first, then the most recently active. */
export function sessionEntries(devices: Device[]): SessionEntry[] {
  const sessions = devices.flatMap((device) => device.sessions.map((session) => ({ device, session })));
  return sessions.sort(
    (a, b) => Number(b.session.current) - Number(a.session.current) || (b.session.lastAccess ?? 0) - (a.session.lastAccess ?? 0)
  );
}

/** "Chrome · macOS 15" for a session. */
export function deviceName({ device, session }: SessionEntry): string {
  const browser = session.browser ?? device.browser;
  const os = [device.os, device.osVersion].filter((x) => x && x !== 'Other' && x !== 'Unknown').join(' ');
  return [browser, os].filter((x) => x && x !== 'Other/Unknown').join(' · ') || device.device || 'Unknown device';
}

/** The default `formatDate` of the account widgets: the browser's locale, date and time. */
export function formatDateTime(epochMillis: number): string {
  return new Date(epochMillis).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

/**
 * Whether the organization switcher should hide itself for this error: keycloak-orgs is not
 * installed (a 404, which a cross-origin page usually sees as a failed preflight).
 */
export function organizationsUnavailable(error: unknown): boolean {
  return error instanceof NativeAuthError && (error.statusCode === 404 || error.isNetworkError);
}
